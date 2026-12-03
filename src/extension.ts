import * as vscode from 'vscode';
import * as path from 'path';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as cp from 'child_process';
import * as https from 'https';

// ==========================================
// ТИПИ
// ==========================================

type Severity = 'high' | 'medium' | 'low';
type Scope = 'auto' | 'file' | 'project';
type AnalysisKind = 'code' | 'security' | 'seo';
type ReportKind = AnalysisKind | 'build' | 'pagespeed';

interface Finding {
    line: number;
    severity: Severity;
    message: string;
    category?: string;
}

interface ReportItem {
    line: number;
    severity: Severity;
    message: string;
    category?: string;
    file?: string;
    target: number;
}

interface Totals {
    high: number;
    medium: number;
    low: number;
    total: number;
}

interface NavTarget {
    uri: vscode.Uri;
    line: number;
}

interface ReportState {
    items: ReportItem[];
    totals: Totals;
    navTargets: NavTarget[];
}

interface AnalysisTarget {
    uri: vscode.Uri;
    languageId: string;
    text: string;
    label: string;
}

type Collected =
    | {
        ok: true;
        mode: 'file' | 'project';
        targets: AnalysisTarget[];
        skipped: number;
        truncated: boolean;
    }
    | { ok: false; error: string };

// ==========================================
// КОНСТАНТИ
// ==========================================

const JS_LANGUAGES = [
    'javascript',
    'javascriptreact',
    'typescript',
    'typescriptreact'
];

const KIND_LANGUAGES: Record<AnalysisKind, string[]> = {
    code: ['html', 'css', ...JS_LANGUAGES],
    security: ['html', ...JS_LANGUAGES],
    seo: ['html']
};

const KIND_GLOBS: Record<AnalysisKind, string> = {
    code: '**/*.{html,htm,css,js,jsx,mjs,cjs,ts,tsx,mts,cts}',
    security: '**/*.{html,htm,js,jsx,mjs,cjs,ts,tsx,mts,cts}',
    seo: '**/*.{html,htm}'
};

const KIND_SUPPORTED_TEXT: Record<AnalysisKind, string> = {
    code: 'HTML, CSS, JavaScript і TypeScript',
    security: 'HTML, JavaScript і TypeScript',
    seo: 'HTML'
};

const EXTENSION_LANGUAGES: Record<string, string> = {
    '.html': 'html',
    '.htm': 'html',
    '.css': 'css',
    '.js': 'javascript',
    '.mjs': 'javascript',
    '.cjs': 'javascript',
    '.jsx': 'javascriptreact',
    '.ts': 'typescript',
    '.mts': 'typescript',
    '.cts': 'typescript',
    '.tsx': 'typescriptreact'
};

const RUNNABLE_SCRIPT_TYPES = [
    'module',
    'text/javascript',
    'application/javascript',
    'text/babel',
    'text/jsx'
];

const EXCLUDE_GLOB =
    '**/{node_modules,.git,dist,build,out,.next,.nuxt,.svelte-kit,.output,.turbo,.cache,.parcel-cache,.vscode-test,coverage,vendor,venv,.venv,__pycache__,target}/**';

const MAX_PROJECT_FILES = 500;
const MAX_PROJECT_SCAN = 10000;
const MAX_FILE_CHARS = 1500000;
const MAX_REPORT_ITEMS = 400;
const MAX_DIAGNOSTICS_PER_FILE = 50;

const SEVERITY_RANK: Record<Severity, number> = {
    high: 0,
    medium: 1,
    low: 2
};

const SEVERITY_LABELS: Record<ReportKind, Record<Severity, string>> = {
    build: {
        high: 'ПОМИЛКА',
        medium: 'ПОПЕРЕДЖЕННЯ',
        low: 'ПОРАДА'
    },
    pagespeed: {
        high: 'ПОГАНО',
        medium: 'ПОТРІБНО ПОКРАЩИТИ',
        low: 'ДРІБНИЦІ'
    },
    code: {
        high: 'ПОМИЛКА',
        medium: 'ПОПЕРЕДЖЕННЯ',
        low: 'ПОРАДА'
    },
    security: {
        high: 'ВИСОКИЙ РИЗИК',
        medium: 'СЕРЕДНІЙ РИЗИК',
        low: 'НИЗЬКИЙ РИЗИК'
    },
    seo: {
        high: 'КРИТИЧНО',
        medium: 'ВАЖЛИВО',
        low: 'РЕКОМЕНДАЦІЯ'
    }
};

// ==========================================
// ДОПОМІЖНІ ФУНКЦІЇ
// ==========================================

function plural(count: number, one: string, few: string, many: string): string {
    const lastTwo = count % 100;
    const last = count % 10;

    if (lastTwo >= 11 && lastTwo <= 14) {
        return many;
    }
    if (last === 1) {
        return one;
    }
    if (last >= 2 && last <= 4) {
        return few;
    }
    return many;
}

class LineIndex {
    private readonly starts: number[] = [0];

    constructor(text: string) {
        for (let i = 0; i < text.length; i++) {
            if (text.charCodeAt(i) === 10) {
                this.starts.push(i + 1);
            }
        }
    }

    // Повертає номер рядка (з 1) для позиції у тексті.
    lineOf(index: number): number {
        let low = 0;
        let high = this.starts.length - 1;

        while (low < high) {
            const mid = (low + high + 1) >> 1;
            if (this.starts[mid] <= index) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }

        return low + 1;
    }
}

function finalizeFindings(findings: Finding[]): Finding[] {
    const seen = new Set<string>();
    const unique: Finding[] = [];

    for (const finding of findings) {
        const key = [
            finding.line,
            finding.severity,
            finding.category ?? '',
            finding.message
        ].join('|');

        if (!seen.has(key)) {
            seen.add(key);
            unique.push(finding);
        }
    }

    return unique.sort(
        (a, b) =>
            a.line - b.line ||
            SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]
    );
}

function collectMatches(
    text: string,
    pattern: RegExp,
    lines: LineIndex,
    severity: Severity,
    message: string,
    out: Finding[]
): void {
    const flags = pattern.flags.includes('g')
        ? pattern.flags
        : pattern.flags + 'g';
    const regex = new RegExp(pattern.source, flags);
    let match: RegExpExecArray | null;

    while ((match = regex.exec(text)) !== null) {
        out.push({
            line: lines.lineOf(match.index),
            severity,
            message
        });

        // Захист від нескінченного циклу для regex з нульовою довжиною.
        if (match[0].length === 0) {
            regex.lastIndex++;
        }
    }
}

function withOffset(
    findings: Finding[],
    lineOffset: number,
    category: string
): Finding[] {
    return findings.map(finding => ({
        ...finding,
        line: finding.line + lineOffset,
        category
    }));
}

// ==========================================
// МАСКУВАННЯ JAVASCRIPT / TYPESCRIPT
// ==========================================

const REGEX_PRECEDING_KEYWORDS = new Set([
    'return',
    'typeof',
    'instanceof',
    'in',
    'of',
    'new',
    'delete',
    'void',
    'throw',
    'case',
    'do',
    'else',
    'yield',
    'await'
]);

function isIdentCode(code: number): boolean {
    return (
        (code >= 48 && code <= 57) ||
        (code >= 65 && code <= 90) ||
        (code >= 97 && code <= 122) ||
        code === 95 ||
        code === 36 ||
        code > 127
    );
}

// Замінює пробілами коментарі (завжди) та, за потреби, вміст рядків,
// шаблонних рядків і регулярних виразів. Довжина тексту й переноси
// рядків зберігаються, тому позиції збігаються з оригіналом.
// Код усередині ${...} у шаблонних рядках лишається видимим.
function maskJavaScript(code: string, maskStrings: boolean): string {
    const out = code.split('');
    const n = code.length;

    let lastKind: 'start' | 'word' | 'punct' | 'value' = 'start';
    let lastValue = '';

    const blank = (index: number): void => {
        const ch = out[index];
        if (ch !== '\n' && ch !== '\r') {
            out[index] = ' ';
        }
    };

    const blankRange = (from: number, to: number): void => {
        for (let k = from; k < to && k < n; k++) {
            blank(k);
        }
    };

    const regexAllowed = (next: string): boolean => {
        if (lastKind === 'start') {
            return true;
        }
        if (lastKind === 'value') {
            return false;
        }
        if (lastKind === 'word') {
            return REGEX_PRECEDING_KEYWORDS.has(lastValue);
        }
        if (lastValue === ')' || lastValue === ']' || lastValue === '<') {
            return false;
        }
        if (lastValue === '}') {
            return next !== '>';
        }
        return true;
    };

    const scanQuoted = (start: number): number => {
        const quote = code[start];

        if (maskStrings) {
            blank(start);
        }

        let i = start + 1;

        while (i < n) {
            const ch = code[i];

            if (ch === '\\') {
                if (maskStrings) {
                    blank(i);
                    if (i + 1 < n) {
                        blank(i + 1);
                    }
                }

                if (code[i + 1] === '\r' && code[i + 2] === '\n') {
                    if (maskStrings) {
                        blank(i + 2);
                    }
                    i += 3;
                } else {
                    i += 2;
                }
                continue;
            }

            if (ch === quote) {
                if (maskStrings) {
                    blank(i);
                }
                return i + 1;
            }

            // Незакритий рядок закінчується разом із рядком коду.
            if (ch === '\n' || ch === '\r') {
                return i;
            }

            if (maskStrings) {
                blank(i);
            }
            i++;
        }

        return n;
    };

    const scanRegex = (start: number): number => {
        let i = start + 1;
        let inClass = false;

        while (i < n) {
            const ch = code[i];

            if (ch === '\n' || ch === '\r') {
                return -1;
            }

            if (ch === '\\') {
                i += 2;
                continue;
            }

            if (inClass) {
                if (ch === ']') {
                    inClass = false;
                }
            } else if (ch === '[') {
                inClass = true;
            } else if (ch === '/') {
                return i + 1;
            }

            i++;
        }

        return -1;
    };

    function scanTemplate(start: number): number {
        if (maskStrings) {
            blank(start);
        }

        let i = start + 1;

        while (i < n) {
            const ch = code[i];

            if (ch === '\\') {
                if (maskStrings) {
                    blank(i);
                    if (i + 1 < n) {
                        blank(i + 1);
                    }
                }
                i += 2;
                continue;
            }

            if (ch === '`') {
                if (maskStrings) {
                    blank(i);
                }
                return i + 1;
            }

            if (ch === '$' && code[i + 1] === '{') {
                if (maskStrings) {
                    blank(i);
                    blank(i + 1);
                }

                lastKind = 'start';
                i = scanCode(i + 2, true);

                if (i < n) {
                    if (maskStrings) {
                        blank(i);
                    }
                    i++;
                }
                continue;
            }

            if (maskStrings) {
                blank(i);
            }
            i++;
        }

        return n;
    }

    function scanCode(start: number, inExpression: boolean): number {
        let i = start;
        let depth = 0;

        while (i < n) {
            const ch = code[i];
            const next = code[i + 1];

            if (ch === '/' && next === '/') {
                while (i < n && code[i] !== '\n' && code[i] !== '\r') {
                    blank(i);
                    i++;
                }
                continue;
            }

            if (ch === '/' && next === '*') {
                blank(i);
                blank(i + 1);
                i += 2;

                while (i < n && !(code[i] === '*' && code[i + 1] === '/')) {
                    blank(i);
                    i++;
                }

                if (i < n) {
                    blank(i);
                    blank(i + 1);
                    i += 2;
                }
                continue;
            }

            if (ch === '"' || ch === "'") {
                i = scanQuoted(i);
                lastKind = 'value';
                continue;
            }

            if (ch === '`') {
                i = scanTemplate(i);
                lastKind = 'value';
                continue;
            }

            if (ch === '/') {
                if (regexAllowed(next)) {
                    const end = scanRegex(i);

                    if (end !== -1) {
                        if (maskStrings) {
                            blankRange(i, end);
                        }

                        i = end;

                        while (i < n && isIdentCode(code.charCodeAt(i))) {
                            i++;
                        }

                        lastKind = 'value';
                        continue;
                    }
                }

                lastKind = 'punct';
                lastValue = '/';
                i++;
                continue;
            }

            if (isIdentCode(code.charCodeAt(i))) {
                const wordStart = i;

                while (i < n && isIdentCode(code.charCodeAt(i))) {
                    i++;
                }

                lastKind = 'word';
                lastValue = code.slice(wordStart, i);
                continue;
            }

            if (ch === '{') {
                depth++;
            } else if (ch === '}') {
                if (inExpression && depth === 0) {
                    return i;
                }
                if (depth > 0) {
                    depth--;
                }
            }

            if (ch !== ' ' && ch !== '\t' && ch !== '\n' && ch !== '\r') {
                lastKind = 'punct';
                lastValue = ch;
            }

            i++;
        }

        return i;
    }

    scanCode(0, false);

    return out.join('');
}

// Знаходить виклики postMessage() із origin "*" як другим аргументом.
function findWildcardPostMessageCalls(
    commentsMasked: string,
    scan: string
): number[] {
    const positions: number[] = [];
    const callPattern = /\.\s*postMessage\s*\(/g;
    let callMatch: RegExpExecArray | null;

    while ((callMatch = callPattern.exec(scan)) !== null) {
        const openParen = callPattern.lastIndex - 1;
        const ranges: Array<[number, number]> = [];
        let argumentStart = openParen + 1;
        let depth = 0;
        let closed = false;

        for (let i = openParen + 1; i < scan.length; i++) {
            const ch = scan[i];

            if (ch === '(' || ch === '[' || ch === '{') {
                depth++;
            } else if (ch === ')' || ch === ']' || ch === '}') {
                if (depth === 0) {
                    if (ch === ')') {
                        ranges.push([argumentStart, i]);
                        closed = true;
                    }
                    break;
                }
                depth--;
            } else if (ch === ',' && depth === 0) {
                ranges.push([argumentStart, i]);
                argumentStart = i + 1;
            }
        }

        if (!closed || ranges.length < 2) {
            continue;
        }

        const second = commentsMasked
            .slice(ranges[1][0], ranges[1][1])
            .trim();

        if (
            second === "'*'" ||
            second === '"*"' ||
            /^\{\s*targetOrigin\s*:\s*(['"])\*\1/.test(second)
        ) {
            positions.push(callMatch.index);
        }
    }

    return positions;
}

// ==========================================
// АНАЛІЗ JAVASCRIPT / TYPESCRIPT (ЯКІСТЬ)
// ==========================================

function analyzeJavaScript(code: string, languageId: string): Finding[] {
    const issues: Finding[] = [];
    const lines = new LineIndex(code);
    const scan = maskJavaScript(code, true);

    collectMatches(
        scan,
        /\bconsole\.log\s*\(/g,
        lines,
        'low',
        'Знайдено console.log(). Перевір, чи потрібно залишати його в коді.',
        issues
    );

    collectMatches(
        scan,
        /\bdebugger\b/g,
        lines,
        'medium',
        'Знайдено debugger. Видали точку зупинки перед релізом.',
        issues
    );

    collectMatches(
        scan,
        /\balert\s*\(/g,
        lines,
        'low',
        'Знайдено alert(). Для повідомлень користувачу краще використовувати власний інтерфейс.',
        issues
    );

    collectMatches(
        scan,
        /\beval\s*\(/g,
        lines,
        'high',
        'Знайдено eval(). Ця конструкція може створювати ризики безпеки.',
        issues
    );

    collectMatches(
        scan,
        /\.\s*innerHTML\s*=/g,
        lines,
        'medium',
        'Знайдено присвоєння innerHTML. Перевір джерело HTML на ризик XSS.',
        issues
    );

    collectMatches(
        scan,
        /\bvar\s+[A-Za-z_$]/g,
        lines,
        'low',
        'Знайдено оголошення через var. Краще використовувати let або const.',
        issues
    );

    const emptyCatch = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/g;
    let catchMatch: RegExpExecArray | null;

    while ((catchMatch = emptyCatch.exec(scan)) !== null) {
        const original = code.slice(
            catchMatch.index,
            catchMatch.index + catchMatch[0].length
        );

        // Блок із коментарем усередині вважається навмисним.
        if (/\{\s*\}$/.test(original)) {
            issues.push({
                line: lines.lineOf(catchMatch.index),
                severity: 'medium',
                message: 'Знайдено порожній блок catch. Помилки можуть залишатися непоміченими.'
            });
        }
    }

    const looseEquality = new RegExp(
        '(?<![=!<>+\\-*/%&|^])(?:==|!=)(?!=)',
        'g'
    );
    const looseMatches: number[] = [];
    let looseMatch: RegExpExecArray | null;

    while ((looseMatch = looseEquality.exec(scan)) !== null) {
        looseMatches.push(looseMatch.index);
    }

    if (looseMatches.length > 0) {
        issues.push({
            line: lines.lineOf(looseMatches[0]),
            severity: 'low',
            message: `Знайдено нестрогі порівняння (== або !=): ${looseMatches.length}. Перевір, чи не потрібні === та !==.`
        });
    }

    const todoPattern = /\b(TODO|FIXME|HACK)\b/g;
    let todoMatch: RegExpExecArray | null;

    while ((todoMatch = todoPattern.exec(code)) !== null) {
        issues.push({
            line: lines.lineOf(todoMatch.index),
            severity: 'low',
            message: `Знайдено позначку ${todoMatch[1]}.`
        });
    }

    collectMatches(
        code,
        /@ts-(?:ignore|nocheck)\b/g,
        lines,
        'low',
        'Знайдено директиву, що вимикає перевірку типів TypeScript.',
        issues
    );

    if (languageId.startsWith('typescript')) {
        const anyPattern = /(?::\s*any\b|\bas\s+any\b|<any>)/g;
        const anyMatches: number[] = [];
        let anyMatch: RegExpExecArray | null;

        while ((anyMatch = anyPattern.exec(scan)) !== null) {
            anyMatches.push(anyMatch.index);
        }

        if (anyMatches.length > 0) {
            issues.push({
                line: lines.lineOf(anyMatches[0]),
                severity: 'low',
                message: `Знайдено використання типу any: ${anyMatches.length}. Це вимикає перевірку типів у відповідних місцях.`
            });
        }
    }

    return finalizeFindings(issues);
}

// ==========================================
// БЕЗПЕКА JAVASCRIPT / TYPESCRIPT
// ==========================================

function analyzeJavaScriptSecurity(code: string, jsx: boolean): Finding[] {
    const issues: Finding[] = [];
    const lines = new LineIndex(code);
    const noComments = maskJavaScript(code, false);
    const scan = maskJavaScript(code, true);

    const codeRules: Array<[RegExp, Severity, string]> = [
        [
            /\beval\s*\(/g,
            'high',
            'Небезпечна конструкція eval(). Виконання рядка як коду може призвести до інʼєкції JavaScript.'
        ],
        [
            /\bnew\s+Function\s*\(/g,
            'high',
            'Знайдено new Function(). Динамічне створення функцій може створювати ризик виконання стороннього коду.'
        ],
        [
            /\.\s*innerHTML\s*=/g,
            'high',
            'Знайдено присвоєння innerHTML. Якщо HTML містить недовірені дані, можливий XSS.'
        ],
        [
            /\.\s*outerHTML\s*=/g,
            'high',
            'Знайдено присвоєння outerHTML. Перевір, чи не вставляються недовірені HTML-дані.'
        ],
        [
            /\.\s*insertAdjacentHTML\s*\(/g,
            'high',
            'Знайдено insertAdjacentHTML(). Перевір, чи не передаються в нього недовірені дані.'
        ],
        [
            /\bdocument\s*\.\s*write(?:ln)?\s*\(/g,
            'high',
            'Знайдено document.write(). Такий спосіб вставлення HTML може створювати ризики XSS.'
        ],
        [
            /\bdangerouslySetInnerHTML\b/g,
            'high',
            'Знайдено dangerouslySetInnerHTML. Переконайся, що HTML очищений і не містить небезпечного коду.'
        ],
        [
            /\brejectUnauthorized\s*:\s*false\b/g,
            'high',
            'Вимкнено перевірку TLS-сертифікатів (rejectUnauthorized: false). З’єднання стає вразливим до підміни.'
        ],
        [
            /\bNODE_TLS_REJECT_UNAUTHORIZED\b/g,
            'high',
            'Знайдено NODE_TLS_REJECT_UNAUTHORIZED. Вимкнення перевірки сертифікатів небезпечне.'
        ],
        [
            /\bchild_process\b/g,
            'medium',
            'Використання child_process. Не передавай недовірені дані у команди оболонки.'
        ],
        [
            /\blocalStorage\s*\.\s*setItem\s*\(/g,
            'medium',
            'Знайдено збереження даних у localStorage. Не зберігай там паролі, токени доступу або інші секрети.'
        ],
        [
            /\bsessionStorage\s*\.\s*setItem\s*\(/g,
            'medium',
            'Знайдено збереження даних у sessionStorage. Не зберігай там паролі або секретні токени.'
        ],
        [
            /\bdocument\s*\.\s*cookie\s*=/g,
            'low',
            'Запис у document.cookie. Перевір прапорці Secure і SameSite; HttpOnly з JavaScript встановити неможливо.'
        ]
    ];

    for (const [pattern, severity, message] of codeRules) {
        collectMatches(scan, pattern, lines, severity, message, issues);
    }

    // Правила, яким потрібні значення рядків (коментарі вже вимкнені).
    collectMatches(
        noComments,
        /\bset(?:Timeout|Interval)\s*\(\s*["'`]/g,
        lines,
        'high',
        'setTimeout/setInterval отримує рядок замість функції. Це працює як eval().',
        issues
    );

    collectMatches(
        noComments,
        /\bcreateHash\s*\(\s*["'](?:md5|sha1)["']/gi,
        lines,
        'low',
        'Використано слабкий хеш (MD5/SHA-1). Не застосовуй його для паролів і підписів.',
        issues
    );

    collectMatches(
        noComments,
        /\b(?:api[_-]?key|apikey|secret|password|passwd|token|access[_-]?key|private[_-]?key|client[_-]?secret)\w*\s*[:=]\s*(["'`])[^"'`\s]{8,}\1/gi,
        lines,
        'high',
        'Схоже на секрет, записаний прямо в коді. Винеси його в змінні середовища.',
        issues
    );

    collectMatches(
        noComments,
        /\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{36}\b|\bsk-[A-Za-z0-9_-]{20,}|\bAIza[0-9A-Za-z_-]{35}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
        lines,
        'high',
        'Знайдено ключ або токен відомого формату (AWS, GitHub, OpenAI, Google, Slack або приватний ключ).',
        issues
    );

    collectMatches(
        noComments,
        /\bservice_role\b|\bsb_secret_[A-Za-z0-9_-]+/g,
        lines,
        'high',
        'Згадка service_role або секретного ключа Supabase. Такі ключі не можна використовувати в клієнтському коді.',
        issues
    );

    collectMatches(
        noComments,
        /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
        lines,
        'low',
        'Знайдено JWT у коді. Публічний anon-ключ допустимий, але секретні ключі (наприклад service_role) зберігати в клієнтському коді не можна.',
        issues
    );

    collectMatches(
        noComments,
        /["'`]http:\/\/(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|www\.w3\.org\b|schemas\.)[^"'`\s]+/g,
        lines,
        'low',
        'Знайдено незахищену адресу http://. Використовуй HTTPS.',
        issues
    );

    for (const position of findWildcardPostMessageCalls(noComments, scan)) {
        issues.push({
            line: lines.lineOf(position),
            severity: 'medium',
            message: 'Знайдено postMessage() із цільовим origin "*". Перевір, чи можна вказати конкретний origin.'
        });
    }

    if (jsx) {
        const blankPattern = /\btarget\s*=\s*\{?\s*["']_blank["']/g;
        let blankMatch: RegExpExecArray | null;

        while ((blankMatch = blankPattern.exec(noComments)) !== null) {
            const tagStart = noComments.lastIndexOf('<', blankMatch.index);

            if (tagStart < 0) {
                continue;
            }

            let tagEnd = blankMatch.index;
            const limit = Math.min(noComments.length, blankMatch.index + 2000);

            while (tagEnd < limit) {
                if (noComments[tagEnd] === '>' && noComments[tagEnd - 1] !== '=') {
                    break;
                }
                tagEnd++;
            }

            const tagText = noComments.slice(tagStart, tagEnd);

            if (
                /^<a[\s>]/i.test(tagText) &&
                !/\b(?:noopener|noreferrer)\b/i.test(tagText)
            ) {
                issues.push({
                    line: lines.lineOf(blankMatch.index),
                    severity: 'low',
                    message: 'Посилання target="_blank" без rel="noopener" або rel="noreferrer".'
                });
            }
        }
    }

    return finalizeFindings(issues);
}

// ==========================================
// РОЗБІР HTML
// ==========================================

interface HtmlAttr {
    value: string;
    index: number;
}

interface HtmlTag {
    name: string;
    closing: boolean;
    selfClosing: boolean;
    attrs: Map<string, HtmlAttr>;
    index: number;
    end: number;
}

interface HtmlBlock {
    name: 'script' | 'style';
    attrs: Map<string, HtmlAttr>;
    contentStart: number;
    content: string;
}

interface ParsedHtml {
    text: string;
    tags: HtmlTag[];
    blocks: HtmlBlock[];
    lines: LineIndex;
}

function maskHtmlComments(html: string): string {
    return html.replace(/<!--[\s\S]*?-->/g, match =>
        match.replace(/[^\n\r]/g, ' ')
    );
}

function parseAttributes(
    attrText: string,
    baseIndex: number
): Map<string, HtmlAttr> {
    const attrs = new Map<string, HtmlAttr>();
    const regex =
        /([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
    let match: RegExpExecArray | null;

    while ((match = regex.exec(attrText)) !== null) {
        const name = match[1].toLowerCase();

        if (!attrs.has(name)) {
            attrs.set(name, {
                value: match[2] ?? match[3] ?? match[4] ?? '',
                index: baseIndex + match.index
            });
        }
    }

    return attrs;
}

function parseHtml(code: string): ParsedHtml {
    const text = maskHtmlComments(code);
    const tags: HtmlTag[] = [];
    const blocks: HtmlBlock[] = [];
    const tagRegex =
        /<(\/?)([a-zA-Z][a-zA-Z0-9:-]*)((?:"[^"]*"|'[^']*'|[^'">])*)>/g;
    let match: RegExpExecArray | null;

    while ((match = tagRegex.exec(text)) !== null) {
        const closing = match[1] === '/';
        const name = match[2].toLowerCase();
        const attrText = match[3];
        const attrBase = match.index + 1 + match[1].length + match[2].length;

        const tag: HtmlTag = {
            name,
            closing,
            selfClosing: /\/\s*$/.test(attrText),
            attrs: closing ? new Map() : parseAttributes(attrText, attrBase),
            index: match.index,
            end: match.index + match[0].length
        };

        tags.push(tag);

        if (
            !closing &&
            !tag.selfClosing &&
            (name === 'script' || name === 'style')
        ) {
            const closeRegex = new RegExp(
                '</' + name + '(?![a-zA-Z0-9])',
                'gi'
            );
            closeRegex.lastIndex = tag.end;

            const closeMatch = closeRegex.exec(text);
            const contentEnd = closeMatch ? closeMatch.index : text.length;

            blocks.push({
                name,
                attrs: tag.attrs,
                contentStart: tag.end,
                content: code.slice(tag.end, contentEnd)
            });

            tagRegex.lastIndex = contentEnd;
        }
    }

    return { text, tags, blocks, lines: new LineIndex(code) };
}

function attrValue(tag: HtmlTag, name: string): string {
    return tag.attrs.get(name)?.value ?? '';
}

function stripTags(fragment: string): string {
    return fragment
        .replace(/<(script|style)\b[\s\S]*?<\/\1\s*>/gi, ' ')
        .replace(
            /<img\b[^>]*?\balt\s*=\s*(?:"([^"]*)"|'([^']*)')[^>]*>/gi,
            (_match: string, double?: string, single?: string) =>
                ' ' + (double ?? single ?? '') + ' '
        )
        .replace(/<[^>]*>/g, ' ')
        .replace(/&nbsp;|&#160;/gi, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function findDocumentTitle(parsed: ParsedHtml): { tag?: HtmlTag; text: string } {
    let svgDepth = 0;

    for (let i = 0; i < parsed.tags.length; i++) {
        const tag = parsed.tags[i];

        if (tag.name === 'svg') {
            if (!tag.closing && !tag.selfClosing) {
                svgDepth++;
            } else if (tag.closing && svgDepth > 0) {
                svgDepth--;
            }
            continue;
        }

        if (tag.name === 'title' && !tag.closing && svgDepth === 0) {
            let closeIndex = parsed.text.length;

            for (let j = i + 1; j < parsed.tags.length; j++) {
                if (parsed.tags[j].name === 'title' && parsed.tags[j].closing) {
                    closeIndex = parsed.tags[j].index;
                    break;
                }
            }

            return {
                tag,
                text: stripTags(parsed.text.slice(tag.end, closeIndex))
            };
        }
    }

    return { text: '' };
}

// ==========================================
// АНАЛІЗ HTML (ЯКІСТЬ)
// ==========================================

const DEPRECATED_TAGS = [
    'font',
    'center',
    'marquee',
    'blink',
    'frame',
    'frameset',
    'big',
    'strike',
    'tt'
];

function analyzeHtml(code: string): Finding[] {
    const parsed = parseHtml(code);
    const { tags, lines } = parsed;
    const openTags = tags.filter(tag => !tag.closing);
    const issues: Finding[] = [];

    const add = (line: number, severity: Severity, message: string): void => {
        issues.push({ line, severity, message, category: 'HTML' });
    };

    const htmlTag = openTags.find(tag => tag.name === 'html');
    const headTag = openTags.find(tag => tag.name === 'head');
    const isDocument = htmlTag !== undefined || headTag !== undefined;
    const anchor = htmlTag ?? headTag;
    const anchorLine = anchor ? lines.lineOf(anchor.index) : 1;

    if (isDocument) {
        if (!/^\s*<!doctype\s+html/i.test(parsed.text.replace(/^﻿/, ''))) {
            add(
                1,
                'medium',
                'Відсутній <!DOCTYPE html> на початку документа. Без нього браузер працює у режимі сумісності.'
            );
        }

        if (!htmlTag || !attrValue(htmlTag, 'lang').trim()) {
            add(
                htmlTag ? lines.lineOf(htmlTag.index) : anchorLine,
                'medium',
                'Відсутній атрибут lang у тегу <html>.'
            );
        }

        const metas = openTags.filter(tag => tag.name === 'meta');

        if (
            !metas.some(
                tag =>
                    tag.attrs.has('charset') ||
                    attrValue(tag, 'http-equiv').toLowerCase() === 'content-type'
            )
        ) {
            add(anchorLine, 'medium', 'Не вказано кодування документа через meta charset.');
        }

        if (!metas.some(tag => attrValue(tag, 'name').toLowerCase() === 'viewport')) {
            add(anchorLine, 'medium', 'Відсутній meta viewport для адаптивного відображення.');
        }

        const title = findDocumentTitle(parsed);

        if (!title.tag || !title.text) {
            add(
                title.tag ? lines.lineOf(title.tag.index) : anchorLine,
                'medium',
                'Відсутній або порожній тег title.'
            );
        }
    }

    openTags
        .filter(tag => tag.name === 'img')
        .forEach(tag => {
            if (!tag.attrs.has('alt')) {
                add(lines.lineOf(tag.index), 'medium', 'Зображення не має атрибута alt.');
            }
        });

    const firstIdLine = new Map<string, number>();

    for (const tag of openTags) {
        const id = attrValue(tag, 'id').trim();

        if (!id) {
            continue;
        }

        const line = lines.lineOf(tag.index);
        const firstLine = firstIdLine.get(id);

        if (firstLine === undefined) {
            firstIdLine.set(id, line);
        } else {
            add(
                line,
                'medium',
                `Повторюваний id "${id}" (перше використання — рядок ${firstLine}). Значення id мають бути унікальними.`
            );
        }
    }

    for (const tag of openTags) {
        if (DEPRECATED_TAGS.includes(tag.name)) {
            add(
                lines.lineOf(tag.index),
                'low',
                `Застарілий тег <${tag.name}>. Замінь його на CSS або сучасну розмітку.`
            );
        }

        if (tag.name === 'a' && tag.attrs.has('href') && !attrValue(tag, 'href').trim()) {
            add(lines.lineOf(tag.index), 'low', 'Посилання з порожнім href.');
        }
    }

    const runnable = (block: HtmlBlock): boolean => {
        const type = (block.attrs.get('type')?.value ?? '').trim().toLowerCase();
        return type === '' || RUNNABLE_SCRIPT_TYPES.includes(type);
    };

    for (const block of parsed.blocks) {
        if (!block.content.trim()) {
            continue;
        }

        const offset = lines.lineOf(block.contentStart) - 1;

        if (block.name === 'script') {
            if (!block.attrs.has('src') && runnable(block)) {
                issues.push(
                    ...withOffset(analyzeJavaScript(block.content, 'javascript'), offset, 'JavaScript')
                );
            }
        } else {
            issues.push(...withOffset(analyzeCss(block.content), offset, 'CSS'));
        }
    }

    return finalizeFindings(issues);
}

// ==========================================
// БЕЗПЕКА HTML
// ==========================================

function isRemoteUrl(value: string): boolean {
    return /^\s*(?:https?:)?\/\//i.test(value);
}

function analyzeHtmlSecurity(code: string): Finding[] {
    const parsed = parseHtml(code);
    const { tags, lines } = parsed;
    const issues: Finding[] = [];
    const urlAttributes = ['href', 'src', 'action', 'formaction', 'xlink:href'];

    for (const tag of tags) {
        if (tag.closing) {
            continue;
        }

        for (const [name, attr] of tag.attrs) {
            const line = lines.lineOf(attr.index);

            if (/^on[a-z]+$/.test(name)) {
                issues.push({
                    line,
                    severity: 'medium',
                    message: 'Знайдено вбудований обробник події HTML, наприклад onclick. Перевір можливість використання addEventListener().'
                });
            }

            if (
                urlAttributes.includes(name) &&
                /^[\s\u0000-\u001f]*javascript:/i.test(attr.value)
            ) {
                issues.push({
                    line,
                    severity: 'high',
                    message: 'Знайдено URL зі схемою javascript:. Такі посилання можуть виконувати JavaScript.'
                });
            }
        }

        const line = lines.lineOf(tag.index);

        if (tag.name === 'script' && tag.attrs.has('src')) {
            const src = attrValue(tag, 'src');

            if (/^\s*http:\/\//i.test(src)) {
                issues.push({
                    line,
                    severity: 'medium',
                    message: 'Знайдено зовнішній скрипт через HTTP. Використовуй HTTPS.'
                });
            }

            if (isRemoteUrl(src) && !tag.attrs.has('integrity')) {
                issues.push({
                    line,
                    severity: 'low',
                    message: 'Зовнішній скрипт не має атрибута integrity. Для ресурсів CDN розглянь Subresource Integrity.'
                });
            }
        }

        if (tag.name === 'iframe' && !tag.attrs.has('sandbox')) {
            issues.push({
                line,
                severity: 'medium',
                message: 'Знайдено iframe без sandbox. Перевір, чи потрібне обмеження можливостей вбудованого документа.'
            });
        }

        if (tag.name === 'a' && attrValue(tag, 'target').toLowerCase() === '_blank') {
            const relValues = attrValue(tag, 'rel').toLowerCase().split(/\s+/);

            if (!relValues.includes('noopener') && !relValues.includes('noreferrer')) {
                issues.push({
                    line,
                    severity: 'medium',
                    message: 'Знайдено посилання target="_blank" без rel="noopener" або rel="noreferrer".'
                });
            }
        }

        if (tag.name === 'form' && /^\s*http:\/\//i.test(attrValue(tag, 'action'))) {
            issues.push({
                line,
                severity: 'medium',
                message: 'Форма надсилає дані через HTTP. Використовуй HTTPS.'
            });
        }

        if (
            ['img', 'iframe', 'link', 'audio', 'video', 'source'].includes(tag.name)
        ) {
            const resource = attrValue(tag, tag.name === 'link' ? 'href' : 'src');

            if (
                /^\s*http:\/\/(?!localhost\b|127\.0\.0\.1\b)/i.test(resource) &&
                !(tag.name === 'link' && !/stylesheet|icon|preload/i.test(attrValue(tag, 'rel')))
            ) {
                issues.push({
                    line,
                    severity: 'low',
                    message: `Ресурс <${tag.name}> завантажується через HTTP. Використовуй HTTPS, щоб уникнути змішаного вмісту.`
                });
            }
        }

        if (tag.name === 'input' && attrValue(tag, 'type').toLowerCase() === 'password') {
            const autocomplete = attrValue(tag, 'autocomplete').toLowerCase();

            if (autocomplete === '') {
                issues.push({
                    line,
                    severity: 'low',
                    message: 'Поле пароля без атрибута autocomplete. Вкажи current-password або new-password для менеджерів паролів.'
                });
            }
        }
    }

    for (const block of parsed.blocks) {
        if (
            block.name !== 'script' ||
            block.attrs.has('src') ||
            !block.content.trim()
        ) {
            continue;
        }

        const type = (block.attrs.get('type')?.value ?? '').trim().toLowerCase();

        if (type !== '' && !RUNNABLE_SCRIPT_TYPES.includes(type)) {
            continue;
        }

        const offset = lines.lineOf(block.contentStart) - 1;

        issues.push(
            ...withOffset(
                analyzeJavaScriptSecurity(block.content, false),
                offset,
                'JavaScript'
            ).map(finding => ({ ...finding, category: undefined }))
        );
    }

    return finalizeFindings(issues);
}

// ==========================================
// SEO-АНАЛІЗ HTML
// ==========================================

interface SeoResult {
    findings: Finding[];
    isFragment: boolean;
    title: string;
    titleLine: number;
    description: string;
    descriptionLine: number;
}

const GENERIC_LINK_TEXTS = [
    'тут',
    'here',
    'click here',
    'натисни тут',
    'натисніть тут',
    'детальніше',
    'докладніше',
    'more',
    'read more',
    'читати далі',
    'дізнатися більше',
    'дізнатись більше',
    'посилання',
    'link'
];

function analyzeSeoHtml(code: string): SeoResult {
    const parsed = parseHtml(code);
    const { tags, lines } = parsed;
    const openTags = tags.filter(tag => !tag.closing);
    const findings: Finding[] = [];

    const result: SeoResult = {
        findings,
        isFragment: false,
        title: '',
        titleLine: 1,
        description: '',
        descriptionLine: 1
    };

    const htmlTag = openTags.find(tag => tag.name === 'html');
    const headTag = openTags.find(tag => tag.name === 'head');

    if (!htmlTag && !headTag) {
        result.isFragment = true;
        return result;
    }

    const anchor = headTag ?? htmlTag;
    const headLine = anchor ? lines.lineOf(anchor.index) : 1;

    const add = (line: number, severity: Severity, message: string): void => {
        findings.push({ line, severity, message });
    };

    const metas = openTags.filter(tag => tag.name === 'meta');
    const metaByName = (name: string): HtmlTag | undefined =>
        metas.find(tag => attrValue(tag, 'name').trim().toLowerCase() === name);
    const metaByProperty = (property: string): HtmlTag | undefined =>
        metas.find(tag => attrValue(tag, 'property').trim().toLowerCase() === property);

    // lang
    if (!htmlTag || !attrValue(htmlTag, 'lang').trim()) {
        add(
            htmlTag ? lines.lineOf(htmlTag.index) : headLine,
            'medium',
            'Відсутній атрибут lang у <html>. Пошуковики й скрінрідери гірше визначають мову сторінки.'
        );
    }

    // charset
    if (
        !metas.some(
            tag =>
                tag.attrs.has('charset') ||
                attrValue(tag, 'http-equiv').toLowerCase() === 'content-type'
        )
    ) {
        add(headLine, 'medium', 'Не вказано кодування документа (meta charset).');
    }

    // title
    const title = findDocumentTitle(parsed);
    const titleLine = title.tag ? lines.lineOf(title.tag.index) : headLine;
    result.title = title.text;
    result.titleLine = titleLine;

    if (!title.tag) {
        add(headLine, 'high', 'Відсутній тег <title>. Це найважливіший текстовий елемент сторінки для пошуку.');
    } else if (!title.text) {
        add(titleLine, 'high', 'Тег <title> порожній.');
    } else if (title.text.length > 60) {
        add(
            titleLine,
            'low',
            `Заголовок title задовгий (${title.text.length} символів). Оптимально до 60, інакше він обрізається у видачі.`
        );
    } else if (title.text.length < 20) {
        add(
            titleLine,
            'low',
            `Заголовок title занадто короткий (${title.text.length} символів). Опиши сторінку точніше.`
        );
    }

    // description
    const description = metaByName('description');
    const descriptionText = description ? attrValue(description, 'content').trim() : '';
    const descriptionLine = description ? lines.lineOf(description.index) : headLine;
    result.description = descriptionText;
    result.descriptionLine = descriptionLine;

    if (!description) {
        add(headLine, 'high', 'Відсутній meta description. Пошуковики показують його як опис сторінки у видачі.');
    } else if (!descriptionText) {
        add(descriptionLine, 'high', 'Тег meta description порожній.');
    } else if (descriptionText.length > 160) {
        add(
            descriptionLine,
            'low',
            `Опис meta description задовгий (${descriptionText.length} символів). Оптимально 70–160.`
        );
    } else if (descriptionText.length < 70) {
        add(
            descriptionLine,
            'low',
            `Опис meta description закороткий (${descriptionText.length} символів). Оптимально 70–160.`
        );
    }

    // viewport
    const viewport = metaByName('viewport');

    if (!viewport) {
        add(headLine, 'high', 'Відсутній meta viewport. Без нього сторінка погано відображається на телефонах.');
    } else {
        const content = attrValue(viewport, 'content').toLowerCase();
        const viewportLine = lines.lineOf(viewport.index);

        if (!/width\s*=\s*device-width/.test(content)) {
            add(viewportLine, 'medium', 'У meta viewport немає width=device-width.');
        }
        if (/user-scalable\s*=\s*(?:no|0)|maximum-scale\s*=\s*1(?:\.0)?(?!\d)/.test(content)) {
            add(viewportLine, 'medium', 'Meta viewport забороняє масштабування сторінки. Це погіршує доступність.');
        }
    }

    // canonical
    const canonical = openTags.find(
        tag =>
            tag.name === 'link' &&
            attrValue(tag, 'rel').toLowerCase().split(/\s+/).includes('canonical')
    );

    if (!canonical) {
        add(headLine, 'low', 'Немає канонічного посилання <link rel="canonical">. Воно допомагає уникнути дублів сторінки.');
    } else {
        const href = attrValue(canonical, 'href').trim();
        const canonicalLine = lines.lineOf(canonical.index);

        if (!href) {
            add(canonicalLine, 'medium', 'Канонічне посилання має порожній href.');
        } else if (!/^https?:\/\//i.test(href)) {
            add(canonicalLine, 'low', 'Канонічний URL краще вказувати повною (абсолютною) адресою.');
        }
    }

    // robots
    const robots = metaByName('robots');

    if (robots) {
        const content = attrValue(robots, 'content').toLowerCase();
        const robotsLine = lines.lineOf(robots.index);

        if (content.includes('noindex')) {
            add(robotsLine, 'high', 'Meta robots містить noindex. Сторінка не потрапить в індекс пошуковиків.');
        }
        if (content.includes('nofollow')) {
            add(robotsLine, 'medium', 'Meta robots містить nofollow. Пошуковики не переходитимуть за посиланнями сторінки.');
        }
    }

    // заголовки
    const h1Tags = openTags.filter(tag => tag.name === 'h1');

    if (h1Tags.length === 0) {
        add(headLine, 'high', 'На сторінці немає заголовка <h1>.');
    } else {
        if (h1Tags.length > 1) {
            add(
                lines.lineOf(h1Tags[1].index),
                'medium',
                `На сторінці кілька заголовків <h1>: ${h1Tags.length}. Зазвичай потрібен один.`
            );
        }

        for (let i = 0; i < tags.length; i++) {
            const tag = tags[i];

            if (tag.name !== 'h1' || tag.closing) {
                continue;
            }

            let closeIndex = parsed.text.length;

            for (let j = i + 1; j < tags.length; j++) {
                if (tags[j].name === 'h1' && tags[j].closing) {
                    closeIndex = tags[j].index;
                    break;
                }
            }

            if (!stripTags(parsed.text.slice(tag.end, closeIndex))) {
                add(lines.lineOf(tag.index), 'medium', 'Заголовок <h1> порожній.');
            }
        }
    }

    let previousLevel = 0;

    for (const tag of openTags) {
        const levelMatch = /^h([1-6])$/.exec(tag.name);

        if (!levelMatch) {
            continue;
        }

        const level = Number(levelMatch[1]);

        if (previousLevel > 0 && level > previousLevel + 1) {
            add(
                lines.lineOf(tag.index),
                'low',
                `Порушено ієрархію заголовків: після <h${previousLevel}> іде <h${level}>.`
            );
        }

        previousLevel = level;
    }

    // Open Graph і Twitter
    const missingOg = ['og:title', 'og:description', 'og:image'].filter(
        property => !metaByProperty(property)
    );

    if (missingOg.length > 0) {
        add(
            headLine,
            'low',
            `Відсутні теги Open Graph: ${missingOg.join(', ')}. Вони покращують вигляд посилання у месенджерах і соцмережах.`
        );
    }

    if (!metaByName('twitter:card')) {
        add(headLine, 'low', 'Відсутній тег twitter:card для красивого прев’ю посилання.');
    }

    // іконка
    if (
        !openTags.some(
            tag =>
                tag.name === 'link' &&
                attrValue(tag, 'rel').toLowerCase().includes('icon')
        )
    ) {
        add(headLine, 'low', 'Не вказано іконку сайту (<link rel="icon">).');
    }

    // зображення
    const images = openTags.filter(tag => tag.name === 'img');

    for (const image of images) {
        if (!image.attrs.has('alt')) {
            const src = attrValue(image, 'src');
            const shortSrc = src.length > 40 ? src.slice(0, 40) + '…' : src;

            add(
                lines.lineOf(image.index),
                'medium',
                `Зображення без атрибута alt${shortSrc ? ' (' + shortSrc + ')' : ''}. Пошуковики не розуміють, що на ньому.`
            );
        }
    }

    const withoutSize = images.filter(
        image => !(image.attrs.has('width') && image.attrs.has('height'))
    );

    if (withoutSize.length > 0) {
        add(
            lines.lineOf(withoutSize[0].index),
            'low',
            `Зображень без width і height: ${withoutSize.length}. Через це сторінка «стрибає» під час завантаження.`
        );
    }

    // посилання
    let openAnchor: HtmlTag | undefined;

    for (const tag of tags) {
        if (tag.name !== 'a') {
            continue;
        }

        if (!tag.closing) {
            openAnchor = tag;
            continue;
        }

        if (!openAnchor) {
            continue;
        }

        const current = openAnchor;
        openAnchor = undefined;

        if (!current.attrs.has('href')) {
            continue;
        }

        const label = stripTags(parsed.text.slice(current.end, tag.index));
        const hasName =
            label !== '' ||
            attrValue(current, 'aria-label').trim() !== '' ||
            attrValue(current, 'aria-labelledby').trim() !== '' ||
            attrValue(current, 'title').trim() !== '';

        if (!hasName) {
            add(
                lines.lineOf(current.index),
                'medium',
                'Посилання без тексту. Пошуковики й скрінрідери не розуміють, куди воно веде.'
            );
        } else if (
            label !== '' &&
            GENERIC_LINK_TEXTS.includes(label.toLowerCase().replace(/[\s.…→»›>]+$/g, ''))
        ) {
            add(
                lines.lineOf(current.index),
                'low',
                `Неінформативний текст посилання «${label}». Опиши, куди воно веде.`
            );
        }
    }

    // структуровані дані
    const jsonLdBlocks = parsed.blocks.filter(
        block =>
            block.name === 'script' &&
            (block.attrs.get('type')?.value ?? '').trim().toLowerCase() ===
            'application/ld+json'
    );

    if (jsonLdBlocks.length === 0) {
        add(headLine, 'low', 'Немає структурованих даних JSON-LD (schema.org). Вони допомагають отримати розширений вигляд у видачі.');
    }

    for (const block of jsonLdBlocks) {
        try {
            JSON.parse(block.content);
        } catch {
            add(
                lines.lineOf(block.contentStart),
                'medium',
                'JSON-LD містить синтаксичну помилку. Пошуковики його проігнорують.'
            );
        }
    }

    // сторінки, що рендеряться на клієнті
    const rootContainer = openTags.find(
        tag =>
            ['div', 'main'].includes(tag.name) &&
            ['root', 'app', '__next', '__nuxt'].includes(attrValue(tag, 'id'))
    );

    if (rootContainer) {
        const bodyTag = openTags.find(tag => tag.name === 'body');
        const bodyStart = bodyTag ? bodyTag.end : 0;
        const bodyClose = tags.find(tag => tag.name === 'body' && tag.closing);
        const bodyText = stripTags(
            parsed.text.slice(bodyStart, bodyClose ? bodyClose.index : parsed.text.length)
        );
        const words = bodyText === '' ? 0 : bodyText.split(' ').length;

        if (words < 30) {
            add(
                lines.lineOf(rootContainer.index),
                'low',
                'У HTML майже немає тексту: вміст, схоже, будується скриптом на клієнті. Пошуковики можуть індексувати його гірше; розглянь SSR або попередній рендеринг.'
            );
        }
    }

    result.findings = finalizeFindings(findings);

    return result;
}

// ==========================================
// АНАЛІЗ CSS
// ==========================================

function removeCssComments(code: string): string {
    let result = '';

    let quote: string | null = null;
    let escaped = false;
    let insideComment = false;

    for (let i = 0; i < code.length; i++) {
        const char = code[i];
        const nextChar = code[i + 1];

        if (insideComment) {
            if (char === '*' && nextChar === '/') {
                insideComment = false;
                i++;
                result += '  ';
            } else {
                result += char === '\n' || char === '\r' ? char : ' ';
            }

            continue;
        }

        if (quote !== null) {
            result += char;

            if (escaped) {
                escaped = false;
                continue;
            }

            if (char === '\\') {
                escaped = true;
                continue;
            }

            if (char === quote || char === '\n') {
                quote = null;
            }

            continue;
        }

        if (char === '"' || char === "'") {
            quote = char;
            result += char;
            continue;
        }

        if (char === '/' && nextChar === '*') {
            insideComment = true;
            result += '  ';
            i++;
            continue;
        }

        result += char;
    }

    return result;
}

function analyzeCss(code: string): Finding[] {
    const issues: Finding[] = [];
    const css = removeCssComments(code);
    const lines = new LineIndex(css);

    interface CssBlock {
        selector: string;
        body: string;
        index: number;
        context: string;
        inKeyframes: boolean;
    }

    const blocks: CssBlock[] = [];
    const stack: Array<{
        selector: string;
        openIndex: number;
        selectorIndex: number;
    }> = [];

    let segmentStart = 0;
    let quote: string | null = null;
    let escaped = false;

    for (let i = 0; i < css.length; i++) {
        const char = css[i];

        if (quote !== null) {
            if (escaped) {
                escaped = false;
                continue;
            }

            if (char === '\\') {
                escaped = true;
                continue;
            }

            if (char === quote || char === '\n') {
                quote = null;
            }

            continue;
        }

        if (char === '"' || char === "'") {
            quote = char;
            continue;
        }

        if (char === '{') {
            const raw = css.slice(segmentStart, i);

            stack.push({
                selector: raw.trim(),
                openIndex: i,
                selectorIndex: segmentStart + (raw.length - raw.trimStart().length)
            });

            segmentStart = i + 1;
            continue;
        }

        if (char === ';') {
            segmentStart = i + 1;
            continue;
        }

        if (char === '}') {
            const current = stack.pop();

            if (!current) {
                issues.push({
                    line: lines.lineOf(i),
                    severity: 'high',
                    message: 'Зайва закриваюча дужка }.'
                });
            } else if (current.selector && !current.selector.startsWith('@')) {
                blocks.push({
                    selector: current.selector,
                    body: css.slice(current.openIndex + 1, i),
                    index: current.selectorIndex,
                    context: stack.map(item => item.selector).join(' > '),
                    inKeyframes: stack.some(item =>
                        /^@(?:-[a-z]+-)?keyframes\b/i.test(item.selector)
                    )
                });
            }

            segmentStart = i + 1;
        }
    }

    for (const open of stack) {
        issues.push({
            line: lines.lineOf(open.openIndex),
            severity: 'high',
            message: `Не закрито дужку { для "${open.selector || 'правила'}".`
        });
    }

    const importantPattern = /!important\b/gi;
    const importantPositions: number[] = [];
    let importantMatch: RegExpExecArray | null;

    while ((importantMatch = importantPattern.exec(css)) !== null) {
        importantPositions.push(importantMatch.index);
    }

    if (importantPositions.length > 0) {
        issues.push({
            line: lines.lineOf(importantPositions[0]),
            severity: 'low',
            message: `Знайдено !important: ${importantPositions.length}. Перевір, чи можна обійтися без примусового пріоритету.`
        });
    }

    for (const block of blocks) {
        if (block.body.trim().length === 0) {
            issues.push({
                line: lines.lineOf(block.index),
                severity: 'low',
                message: `Порожнє CSS-правило: ${block.selector}`
            });
        }
    }

    const firstSeen = new Map<string, { line: number; count: number }>();

    for (const block of blocks) {
        if (block.inKeyframes) {
            continue;
        }

        const key = block.context + '|' + block.selector.replace(/\s+/g, ' ');
        const line = lines.lineOf(block.index);
        const known = firstSeen.get(key);

        if (!known) {
            firstSeen.set(key, { line, count: 1 });
        } else {
            known.count++;
        }
    }

    for (const block of blocks) {
        if (block.inKeyframes) {
            continue;
        }

        const key = block.context + '|' + block.selector.replace(/\s+/g, ' ');
        const known = firstSeen.get(key);

        if (known && known.count > 1) {
            issues.push({
                line: known.line,
                severity: 'low',
                message: `Селектор "${block.selector.replace(/\s+/g, ' ')}" повторюється ${known.count} ${plural(known.count, 'раз', 'рази', 'разів')}.`
            });
            known.count = 1;
        }
    }

    const fixedBlocks = blocks.filter(block =>
        /\bposition\s*:\s*fixed\b/i.test(block.body)
    );

    if (fixedBlocks.length > 0) {
        issues.push({
            line: lines.lineOf(fixedBlocks[0].index),
            severity: 'low',
            message: `Знайдено position: fixed у ${fixedBlocks.length} CSS-правилах. Перевір поведінку на мобільних екранах.`
        });
    }

    collectMatches(
        css,
        /\boutline\s*:\s*(?:none|0)(?![.\w])\s*(?=[;}!])/gi,
        lines,
        'medium',
        'Знайдено outline: none або outline: 0. Переконайся, що для клавіатурної навігації є альтернативний індикатор фокусу.',
        issues
    );

    collectMatches(
        css,
        /\bz-index\s*:\s*\d{4,}/gi,
        lines,
        'low',
        'Дуже велике значення z-index. Зазвичай достатньо невеликих значень.',
        issues
    );

    return finalizeFindings(issues);
}

// ==========================================
// ВИБІР АНАЛІЗАТОРІВ ЗА МОВОЮ
// ==========================================

function analyzeCodeFile(languageId: string, text: string): Finding[] | null {
    if (languageId === 'html') {
        return analyzeHtml(text);
    }
    if (languageId === 'css') {
        return analyzeCss(text);
    }
    if (JS_LANGUAGES.includes(languageId)) {
        return analyzeJavaScript(text, languageId);
    }
    return null;
}

function analyzeSecurityFile(languageId: string, text: string): Finding[] | null {
    if (languageId === 'html') {
        return analyzeHtmlSecurity(text);
    }
    if (JS_LANGUAGES.includes(languageId)) {
        return analyzeJavaScriptSecurity(
            text,
            languageId === 'javascriptreact' || languageId === 'typescriptreact'
        );
    }
    return null;
}

function yieldToEventLoop(): Promise<void> {
    return new Promise(resolve => setImmediate(resolve));
}

function errorMessage(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
    return typeof value === 'object' && value !== null && !Array.isArray(value)
        ? (value as Record<string, unknown>)
        : undefined;
}

function shorten(text: string, max: number): string {
    return text.length > max ? text.slice(0, max - 1) + '…' : text;
}

// ==========================================
// ЗАПУСК ІНСТРУМЕНТІВ ПРОЄКТУ (tsc, ESLint)
// ==========================================

interface ProcessResult {
    stdout: string;
    stderr: string;
    code: number | null;
    timedOut: boolean;
}

// Запускає Node-скрипт через виконуваний файл VS Code у режимі Node.
// Так не потрібна оболонка, і це однаково працює на Windows, macOS і Linux.
function runNodeScript(
    script: string,
    args: string[],
    cwd: string,
    timeoutMs: number
): Promise<ProcessResult> {
    return new Promise(resolve => {
        const limit = 30 * 1024 * 1024;
        let stdout = '';
        let stderr = '';
        let timedOut = false;
        let finished = false;
        let timer: NodeJS.Timeout | undefined;

        const finish = (code: number | null): void => {
            if (finished) {
                return;
            }
            finished = true;
            if (timer) {
                clearTimeout(timer);
            }
            resolve({ stdout, stderr, code, timedOut });
        };

        const child = cp.spawn(process.execPath, [script, ...args], {
            cwd,
            env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
            windowsHide: true
        });

        timer = setTimeout(() => {
            timedOut = true;
            child.kill();
        }, timeoutMs);

        child.stdout.setEncoding('utf8');
        child.stderr.setEncoding('utf8');

        child.stdout.on('data', (chunk: string) => {
            if (stdout.length < limit) {
                stdout += chunk;
            }
        });

        child.stderr.on('data', (chunk: string) => {
            if (stderr.length < limit) {
                stderr += chunk;
            }
        });

        child.on('error', error => {
            stderr += error.message;
            finish(null);
        });

        child.on('close', code => finish(code));
    });
}

// Шукає файл пакета в node_modules цієї папки або батьківських (monorepo).
function findNodeModuleFile(startDir: string, relative: string): string | undefined {
    let dir = startDir;

    for (let depth = 0; depth < 8; depth++) {
        const candidate = path.join(dir, 'node_modules', relative);

        if (fs.existsSync(candidate)) {
            return candidate;
        }

        const parent = path.dirname(dir);

        if (parent === dir) {
            break;
        }
        dir = parent;
    }

    return undefined;
}

function stripJsonComments(text: string): string {
    let out = '';
    let inString = false;
    let escaped = false;

    for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        const next = text[i + 1];

        if (inString) {
            out += ch;

            if (escaped) {
                escaped = false;
            } else if (ch === '\\') {
                escaped = true;
            } else if (ch === '"') {
                inString = false;
            }
            continue;
        }

        if (ch === '"') {
            inString = true;
            out += ch;
            continue;
        }

        if (ch === '/' && next === '/') {
            while (i < text.length && text[i] !== '\n') {
                i++;
            }
            out += '\n';
            continue;
        }

        if (ch === '/' && next === '*') {
            i += 2;
            while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
                i++;
            }
            i++;
            continue;
        }

        out += ch;
    }

    return out;
}

// Повертає tsconfig-файли, які треба перевірити. Для проєктів Vite
// кореневий tsconfig.json лише посилається на tsconfig.app.json тощо.
function listTsProjects(folderPath: string): string[] {
    const root = path.join(folderPath, 'tsconfig.json');

    if (!fs.existsSync(root)) {
        return [];
    }

    const references: string[] = [];

    try {
        const text = stripJsonComments(fs.readFileSync(root, 'utf8')).replace(
            /,(\s*[}\]])/g,
            '$1'
        );
        const json = JSON.parse(text) as { references?: Array<{ path?: unknown }> };

        if (Array.isArray(json.references)) {
            for (const reference of json.references) {
                if (typeof reference.path === 'string') {
                    references.push(reference.path);
                }
            }
        }
    } catch {
        // Некоректний JSON: перевіряємо кореневий файл, tsc сам повідомить про помилку.
    }

    const projects: string[] = [];

    for (const reference of references) {
        let target = path.resolve(folderPath, reference);

        if (!target.toLowerCase().endsWith('.json')) {
            target = path.join(target, 'tsconfig.json');
        }

        if (fs.existsSync(target)) {
            projects.push(target);
        }
    }

    return projects.length > 0 ? projects : [root];
}

interface ToolFinding {
    file?: string;
    line: number;
    severity: Severity;
    message: string;
}

function parseTscOutput(output: string, cwd: string): ToolFinding[] {
    const findings: ToolFinding[] = [];
    const located = /^(.+?)\((\d+),(\d+)\): (error|warning) (TS\d+): (.*)$/;
    const global = /^(error|warning) (TS\d+): (.*)$/;

    for (const rawLine of output.split(/\r?\n/)) {
        const line = rawLine.trim();
        const match = located.exec(line);

        if (match) {
            findings.push({
                file: path.resolve(cwd, match[1]),
                line: Number(match[2]),
                severity: match[4] === 'error' ? 'high' : 'medium',
                message: `${match[6]} [${match[5]}]`
            });
            continue;
        }

        const globalMatch = global.exec(line);

        if (globalMatch) {
            findings.push({
                line: 0,
                severity: globalMatch[1] === 'error' ? 'high' : 'medium',
                message: `${globalMatch[3]} [${globalMatch[2]}]`
            });
        }
    }

    return findings;
}

interface EslintFileResult {
    filePath: string;
    messages: Array<{
        ruleId: string | null;
        severity: number;
        message: string;
        line?: number;
        fatal?: boolean;
    }>;
}

// ==========================================
// GOOGLE PAGESPEED INSIGHTS
// ==========================================

const PSI_ENDPOINT =
    'https://pagespeedonline.googleapis.com/pagespeedonline/v5/runPagespeed';

const PSI_CATEGORIES: Array<[string, string]> = [
    ['performance', 'Швидкодія'],
    ['accessibility', 'Доступність'],
    ['best-practices', 'Найкращі практики'],
    ['seo', 'SEO']
];

function normalizePublicUrl(
    input: string
): { ok: true; url: string } | { ok: false; error: string } {
    let text = input.trim();

    if (!text) {
        return { ok: false, error: 'Введи адресу сайту.' };
    }

    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
        text = 'https://' + text;
    }

    let url: URL;

    try {
        url = new URL(text);
    } catch {
        return { ok: false, error: 'Адреса сайту має неправильний формат.' };
    }

    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        return { ok: false, error: 'Підтримуються лише адреси http:// і https://.' };
    }

    if (url.username || url.password) {
        return { ok: false, error: 'Адреса не повинна містити логін або пароль.' };
    }

    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
    const isIpv6 = host.includes(':');

    const privateIpv4 =
        ipv4 !== null &&
        (Number(ipv4[1]) === 10 ||
            Number(ipv4[1]) === 127 ||
            Number(ipv4[1]) === 0 ||
            (Number(ipv4[1]) === 169 && Number(ipv4[2]) === 254) ||
            (Number(ipv4[1]) === 172 && Number(ipv4[2]) >= 16 && Number(ipv4[2]) <= 31) ||
            (Number(ipv4[1]) === 192 && Number(ipv4[2]) === 168));

    const privateIpv6 =
        isIpv6 && (host === '::1' || host === '::' || /^f[cd]/.test(host) || /^fe80/.test(host));

    if (
        host === 'localhost' ||
        host.endsWith('.localhost') ||
        host.endsWith('.local') ||
        host.endsWith('.internal') ||
        privateIpv4 ||
        privateIpv6 ||
        (!host.includes('.') && !isIpv6)
    ) {
        return {
            ok: false,
            error: 'PageSpeed перевіряє лише публічні сайти. Адреси localhost і локальної мережі Google відкрити не може. Вкажи адресу опублікованого сайту (наприклад на Vercel чи Netlify).'
        };
    }

    return { ok: true, url: url.href };
}

function httpsGetJson(
    url: string,
    timeoutMs: number
): Promise<{ status: number; body: unknown }> {
    return new Promise((resolve, reject) => {
        const request = https.request(
            url,
            { method: 'GET', headers: { Accept: 'application/json' } },
            response => {
                const limit = 30 * 1024 * 1024;
                let data = '';

                response.setEncoding('utf8');

                response.on('data', (chunk: string) => {
                    if (data.length < limit) {
                        data += chunk;
                    }
                });

                response.on('end', () => {
                    let body: unknown;

                    try {
                        body = JSON.parse(data);
                    } catch {
                        body = undefined;
                    }

                    resolve({ status: response.statusCode ?? 0, body });
                });

                response.on('error', reject);
            }
        );

        request.setTimeout(timeoutMs, () => {
            request.destroy(new Error('час очікування відповіді вичерпано'));
        });

        request.on('error', reject);
        request.end();
    });
}

function apiErrorMessage(body: unknown): string {
    const error = asRecord(asRecord(body)?.error);

    return error && typeof error.message === 'string' ? error.message : '';
}

function describeAuditItem(item: Record<string, unknown>): string | undefined {
    const description = typeof item.description === 'string' ? item.description : undefined;
    const url = typeof item.url === 'string' ? item.url : undefined;
    const node = asRecord(item.node);
    const snippet = node && typeof node.snippet === 'string' ? node.snippet : undefined;
    const location = asRecord(item.sourceLocation);
    const locationUrl =
        location && typeof location.url === 'string' ? location.url : undefined;
    const locationLine =
        location && typeof location.line === 'number' ? location.line + 1 : undefined;

    const extras: string[] = [];

    if (typeof item.wastedBytes === 'number' && item.wastedBytes > 0) {
        extras.push(`${Math.round(item.wastedBytes / 1024)} КБ`);
    }
    if (typeof item.wastedMs === 'number' && item.wastedMs > 0) {
        extras.push(`${Math.round(item.wastedMs)} мс`);
    }

    const suffix = extras.length > 0 ? ` (${extras.join(', ')})` : '';

    if (description) {
        const where = locationUrl
            ? ` [${shorten(locationUrl, 60)}${locationLine !== undefined ? ':' + locationLine : ''}]`
            : '';

        return shorten(description.replace(/\s+/g, ' '), 180) + where;
    }

    if (url) {
        return shorten(url, 90) + suffix;
    }

    if (snippet) {
        return shorten(snippet.replace(/\s+/g, ' '), 120);
    }

    return undefined;
}

// Перетворює відповідь PageSpeed Insights (Lighthouse) на список зауважень.
function buildPageSpeedFindings(data: unknown): {
    findings: Finding[];
    scores: string[];
    finalUrl: string;
    runtimeError: string;
} {
    const root = asRecord(data);
    const lighthouse = asRecord(root?.lighthouseResult);
    const result = {
        findings: [] as Finding[],
        scores: [] as string[],
        finalUrl: '',
        runtimeError: ''
    };

    if (!lighthouse) {
        return result;
    }

    if (typeof lighthouse.finalUrl === 'string') {
        result.finalUrl = lighthouse.finalUrl;
    }

    const runtimeError = asRecord(lighthouse.runtimeError);

    if (runtimeError && typeof runtimeError.message === 'string') {
        result.runtimeError = runtimeError.message;
        return result;
    }

    const categories = asRecord(lighthouse.categories) ?? {};
    const audits = asRecord(lighthouse.audits) ?? {};
    const seen = new Set<string>();

    for (const [categoryId, categoryName] of PSI_CATEGORIES) {
        const category = asRecord(categories[categoryId]);

        if (!category) {
            continue;
        }

        if (typeof category.score === 'number') {
            result.scores.push(`${categoryName}: ${Math.round(category.score * 100)} / 100`);
        }

        const refs = Array.isArray(category.auditRefs) ? category.auditRefs : [];

        for (const ref of refs) {
            const id = asRecord(ref)?.id;

            if (typeof id !== 'string' || seen.has(id)) {
                continue;
            }

            const audit = asRecord(audits[id]);

            if (!audit || typeof audit.score !== 'number' || audit.score >= 1) {
                continue;
            }

            const mode = typeof audit.scoreDisplayMode === 'string' ? audit.scoreDisplayMode : '';

            if (['notApplicable', 'manual', 'informative', 'error'].includes(mode)) {
                continue;
            }

            seen.add(id);

            const severity: Severity =
                audit.score < 0.5 ? 'high' : audit.score < 0.9 ? 'medium' : 'low';

            const title = typeof audit.title === 'string' ? audit.title : id;
            const displayValue =
                typeof audit.displayValue === 'string' && audit.displayValue
                    ? ' — ' + audit.displayValue
                    : '';

            const rawDescription =
                typeof audit.description === 'string'
                    ? audit.description.replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/\s+/g, ' ').trim()
                    : '';
            const firstSentence = shorten(rawDescription.split(/(?<=[.!?])\s/)[0] ?? '', 220);

            const lines = [title + displayValue];

            if (firstSentence) {
                lines.push(firstSentence);
            }

            const details = asRecord(audit.details);
            const items = details && Array.isArray(details.items) ? details.items : [];
            let examples = 0;

            for (const item of items) {
                const record = asRecord(item);
                const text = record ? describeAuditItem(record) : undefined;

                if (text) {
                    lines.push('• ' + text);
                    examples++;
                }

                if (examples >= 4) {
                    break;
                }
            }

            result.findings.push({
                line: 0,
                severity,
                message: lines.join('\n'),
                category: categoryName
            });
        }
    }

    return result;
}

// ==========================================
// ПРОВАЙДЕР БІЧНОЇ ПАНЕЛІ
// ==========================================

class ViktorAssistantProvider implements vscode.WebviewViewProvider {
    public static readonly viewType = 'viktorDevAssistant.main';

    private navTargets: NavTarget[] = [];
    private lastEditor: vscode.TextEditor | undefined;

    constructor(private readonly context: vscode.ExtensionContext) { }

    resolveWebviewView(webviewView: vscode.WebviewView): void {
        webviewView.webview.options = {
            enableScripts: true,
            localResourceRoots: []
        };

        webviewView.webview.html = this.getHtml();

        webviewView.webview.onDidReceiveMessage((message: unknown) => {
            void this.handleMessage(webviewView.webview, message);
        });
    }

    public trackEditor(editor: vscode.TextEditor | undefined): void {
        if (editor && this.isAnalyzable(editor.document)) {
            this.lastEditor = editor;
        }
    }

    // ==========================================
    // ОБРОБКА ПОВІДОМЛЕНЬ
    // ==========================================

    private async handleMessage(
        webview: vscode.Webview,
        message: unknown
    ): Promise<void> {
        if (typeof message !== 'object' || message === null) {
            return;
        }

        const data = message as {
            command?: unknown;
            scope?: unknown;
            target?: unknown;
            url?: unknown;
            strategy?: unknown;
            key?: unknown;
        };

        if (data.command === 'goToItem') {
            await this.goToItem(data.target);
            return;
        }

        if (data.command === 'ready') {
            await this.sendInit(webview);
            return;
        }

        if (data.command === 'savePsiKey') {
            await this.savePsiKey(webview, data.key);
            return;
        }

        const scope: Scope =
            data.scope === 'file' || data.scope === 'project'
                ? data.scope
                : 'auto';

        try {
            switch (data.command) {
                case 'analyzeProject':
                    await this.analyzeProject(webview);
                    break;
                case 'analyzeCode':
                    await this.runAnalysis(webview, 'code', scope);
                    break;
                case 'analyzeSecurity':
                    await this.runAnalysis(webview, 'security', scope);
                    break;
                case 'analyzeSeo':
                    await this.runSeo(webview, scope);
                    break;
                case 'analyzeBuild':
                    await this.runBuildCheck(webview);
                    break;
                case 'analyzePageSpeed':
                    if (typeof data.url !== 'string' || data.url.length > 2000) {
                        this.postText(webview, 'Введи адресу сайту.');
                        break;
                    }
                    await this.runPageSpeed(
                        webview,
                        data.url,
                        data.strategy === 'desktop' ? 'desktop' : 'mobile'
                    );
                    break;
                default:
                    return;
            }
        } catch (error) {
            this.postText(webview, `Помилка аналізу: ${errorMessage(error)}`);
        }
    }

    private postText(webview: vscode.Webview, text: string): void {
        void webview.postMessage({ command: 'text', text });
    }

    // ==========================================
    // ПОТОЧНИЙ РЕДАКТОР
    // ==========================================

    private isAnalyzable(document: vscode.TextDocument): boolean {
        return !['output', 'debug', 'comment', 'vscode-terminal'].includes(
            document.uri.scheme
        );
    }

    private getTargetEditor(): vscode.TextEditor | undefined {
        const active = vscode.window.activeTextEditor;

        if (active && this.isAnalyzable(active.document)) {
            return active;
        }

        if (this.lastEditor && !this.lastEditor.document.isClosed) {
            return this.lastEditor;
        }

        return vscode.window.visibleTextEditors.find(editor =>
            this.isAnalyzable(editor.document)
        );
    }

    // ==========================================
    // ЗБІР ФАЙЛІВ ДЛЯ АНАЛІЗУ
    // ==========================================

    private async collectTargets(
        kind: AnalysisKind,
        scope: Scope
    ): Promise<Collected> {
        const supported = KIND_LANGUAGES[kind];
        const editor = this.getTargetEditor();
        const editorSupported =
            editor !== undefined && supported.includes(editor.document.languageId);
        const folders = vscode.workspace.workspaceFolders;
        const hasWorkspace = folders !== undefined && folders.length > 0;

        let mode: 'file' | 'project';

        if (scope === 'file') {
            mode = 'file';
        } else if (scope === 'project') {
            mode = 'project';
        } else if (editorSupported) {
            mode = 'file';
        } else if (hasWorkspace) {
            mode = 'project';
        } else {
            mode = 'file';
        }

        if (mode === 'file') {
            if (!editor) {
                return {
                    ok: false,
                    error: `Помилка: спочатку відкрий файл (${KIND_SUPPORTED_TEXT[kind]}) або обери область «Проєкт».`
                };
            }

            if (!editorSupported) {
                return {
                    ok: false,
                    error: [
                        `Файл: ${path.basename(editor.document.fileName)}`,
                        `Мова: ${editor.document.languageId}`,
                        '',
                        `Для цього типу файлу перевірку не виконано. Підтримуються: ${KIND_SUPPORTED_TEXT[kind]}.`
                    ].join('\n')
                };
            }

            const text = editor.document.getText();

            if (text.length > MAX_FILE_CHARS) {
                return {
                    ok: false,
                    error: 'Файл завеликий для аналізу (понад 1,5 млн символів).'
                };
            }

            return {
                ok: true,
                mode: 'file',
                targets: [
                    {
                        uri: editor.document.uri,
                        languageId: editor.document.languageId,
                        text,
                        label: path.basename(editor.document.fileName)
                    }
                ],
                skipped: 0,
                truncated: false
            };
        }

        if (!hasWorkspace) {
            return {
                ok: false,
                error: 'Помилка: щоб перевірити проєкт, відкрий папку проєкту у VS Code.'
            };
        }

        const found = await vscode.workspace.findFiles(
            KIND_GLOBS[kind],
            EXCLUDE_GLOB,
            MAX_PROJECT_FILES + 1
        );

        found.sort((a, b) => a.fsPath.localeCompare(b.fsPath));

        const truncated = found.length > MAX_PROJECT_FILES;
        const list = found.slice(0, MAX_PROJECT_FILES);
        const openDocuments = new Map<string, vscode.TextDocument>();

        for (const document of vscode.workspace.textDocuments) {
            openDocuments.set(document.uri.toString(), document);
        }

        const targets: AnalysisTarget[] = [];
        let skipped = 0;

        for (let index = 0; index < list.length; index++) {
            const uri = list[index];

            if (/\.min\.(?:js|css)$/i.test(uri.path) || /\.d\.ts$/i.test(uri.path)) {
                skipped++;
                continue;
            }

            const openDocument = openDocuments.get(uri.toString());
            let text: string;
            let languageId: string;

            if (openDocument) {
                text = openDocument.getText();
                languageId = openDocument.languageId;
            } else {
                try {
                    const bytes = await vscode.workspace.fs.readFile(uri);
                    text = Buffer.from(bytes).toString('utf8');
                } catch {
                    skipped++;
                    continue;
                }

                languageId = EXTENSION_LANGUAGES[path.extname(uri.path).toLowerCase()] ?? '';
            }

            if (!supported.includes(languageId)) {
                continue;
            }

            if (text.length > MAX_FILE_CHARS) {
                skipped++;
                continue;
            }

            targets.push({
                uri,
                languageId,
                text,
                label: vscode.workspace.asRelativePath(uri, false)
            });

            if (index % 20 === 19) {
                await yieldToEventLoop();
            }
        }

        return { ok: true, mode: 'project', targets, skipped, truncated };
    }

    // ==========================================
    // СПІЛЬНІ ФУНКЦІЇ ЗВІТУ
    // ==========================================

    private createState(): ReportState {
        return {
            items: [],
            totals: { high: 0, medium: 0, low: 0, total: 0 },
            navTargets: []
        };
    }

    private pushFinding(
        state: ReportState,
        uri: vscode.Uri | undefined,
        file: string | undefined,
        finding: Finding
    ): void {
        state.totals[finding.severity]++;
        state.totals.total++;

        const target = uri
            ? state.navTargets.push({ uri, line: finding.line }) - 1
            : -1;

        state.items.push({
            line: finding.line,
            severity: finding.severity,
            message: finding.message,
            category: finding.category,
            file,
            target
        });
    }

    private sendReport(
        webview: vscode.Webview,
        kind: ReportKind,
        title: string,
        meta: string[],
        state: ReportState,
        mode: 'file' | 'project',
        emptyText: string,
        note: string
    ): void {
        const items = state.items.slice();

        if (mode === 'project') {
            items.sort(
                (a, b) =>
                    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
                    (a.file ?? '').localeCompare(b.file ?? '') ||
                    a.line - b.line
            );
        } else {
            items.sort(
                (a, b) =>
                    a.line - b.line ||
                    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]
            );
        }

        const shown = items.slice(0, MAX_REPORT_ITEMS);

        if (items.length > shown.length) {
            meta.push(
                `Показано перші ${shown.length} із ${items.length} зауважень (спочатку найважливіші).`
            );
        }

        this.navTargets = state.navTargets;

        void webview.postMessage({
            command: 'report',
            title,
            meta,
            labels: SEVERITY_LABELS[kind],
            totals: state.totals,
            items: shown,
            emptyText,
            note
        });
    }

    private fileMeta(target: AnalysisTarget, withChars: boolean): string[] {
        const meta = [
            `Файл: ${target.label}`,
            `Мова: ${target.languageId}`,
            `Кількість рядків: ${target.text.split('\n').length}`
        ];

        if (withChars) {
            meta.push(`Кількість символів: ${target.text.length}`);
        }

        return meta;
    }

    private projectMeta(collected: {
        targets: AnalysisTarget[];
        skipped: number;
        truncated: boolean;
    }): string[] {
        const meta = [
            'Область: весь проєкт',
            `Перевірено файлів: ${collected.targets.length}`
        ];

        if (collected.truncated) {
            meta.push(`Файлів забагато: перевірено перші ${MAX_PROJECT_FILES}.`);
        }
        if (collected.skipped > 0) {
            meta.push(
                `Пропущено файлів (мінімізовані, декларації, завеликі або недоступні): ${collected.skipped}`
            );
        }

        return meta;
    }

    // ==========================================
    // АНАЛІЗ КОДУ ТА БЕЗПЕКИ
    // ==========================================

    private async runAnalysis(
        webview: vscode.Webview,
        kind: 'code' | 'security',
        scope: Scope
    ): Promise<void> {
        const collected = await this.collectTargets(kind, scope);

        if (!collected.ok) {
            this.postText(webview, collected.error);
            return;
        }

        if (collected.targets.length === 0) {
            this.postText(
                webview,
                `У проєкті не знайдено файлів для перевірки (${KIND_SUPPORTED_TEXT[kind]}).`
            );
            return;
        }

        const state = this.createState();
        let errors = 0;
        let warnings = 0;

        for (let index = 0; index < collected.targets.length; index++) {
            const target = collected.targets[index];
            const file = collected.mode === 'project' ? target.label : undefined;
            const findings =
                kind === 'code'
                    ? analyzeCodeFile(target.languageId, target.text)
                    : analyzeSecurityFile(target.languageId, target.text);

            for (const finding of findings ?? []) {
                this.pushFinding(state, target.uri, file, finding);
            }

            if (kind === 'code') {
                const diagnostics = vscode.languages.getDiagnostics(target.uri);
                let added = 0;

                for (const diagnostic of diagnostics) {
                    let severity: Severity = 'low';

                    if (diagnostic.severity === vscode.DiagnosticSeverity.Error) {
                        errors++;
                        severity = 'high';
                    } else if (diagnostic.severity === vscode.DiagnosticSeverity.Warning) {
                        warnings++;
                        severity = 'medium';
                    }

                    if (added >= MAX_DIAGNOSTICS_PER_FILE) {
                        continue;
                    }

                    added++;

                    const source = diagnostic.source ? ` [${diagnostic.source}]` : '';

                    this.pushFinding(state, target.uri, file, {
                        line: diagnostic.range.start.line + 1,
                        severity,
                        message: diagnostic.message.split('\n')[0] + source,
                        category: 'VS Code'
                    });
                }
            }

            if (index % 20 === 19) {
                await yieldToEventLoop();
            }
        }

        const meta =
            collected.mode === 'file'
                ? this.fileMeta(collected.targets[0], kind === 'code')
                : this.projectMeta(collected);

        if (kind === 'code') {
            meta.push(`Діагностика VS Code: помилок ${errors}, попереджень ${warnings}`);
        }

        if (kind === 'code') {
            this.sendReport(
                webview,
                kind,
                'АНАЛІЗ КОДУ',
                meta,
                state,
                collected.mode,
                'Зауважень за перевіреними правилами не знайдено.',
                'Натисни на зауваження, щоб перейти до відповідного рядка. Це статичні евристичні правила, можливі хибні спрацювання.'
            );
        } else {
            this.sendReport(
                webview,
                kind,
                'ПЕРЕВІРКА БЕЗПЕКИ',
                meta,
                state,
                collected.mode,
                'За перевіреними правилами потенційних ризиків не знайдено.',
                'Натисни на зауваження, щоб перейти до відповідного рядка. Це статична евристична перевірка, а не повний аудит безпеки. Можливі хибні спрацювання.'
            );
        }
    }

    // ==========================================
    // SEO-АНАЛІЗ
    // ==========================================

    private async runSeo(webview: vscode.Webview, scope: Scope): Promise<void> {
        const collected = await this.collectTargets('seo', scope);

        if (!collected.ok) {
            this.postText(webview, collected.error);
            return;
        }

        if (collected.targets.length === 0) {
            this.postText(
                webview,
                [
                    'У проєкті не знайдено HTML-файлів для SEO-аналізу.',
                    '',
                    'Якщо сайт зроблено на React, Next.js чи подібному фреймворку, метатеги задаються в коді компонентів. Відкрий зібраний або кореневий index.html і запусти аналіз для файлу.'
                ].join('\n')
            );
            return;
        }

        const state = this.createState();
        const pages: Array<{
            uri: vscode.Uri;
            label: string;
            title: string;
            titleLine: number;
            description: string;
            descriptionLine: number;
        }> = [];
        let fragments = 0;

        for (let index = 0; index < collected.targets.length; index++) {
            const target = collected.targets[index];
            const file = collected.mode === 'project' ? target.label : undefined;
            const seo = analyzeSeoHtml(target.text);

            if (seo.isFragment) {
                fragments++;

                if (collected.mode === 'file') {
                    this.pushFinding(state, target.uri, file, {
                        line: 1,
                        severity: 'low',
                        message: 'Файл схожий на фрагмент без <html> і <head>. SEO-правила для повного документа не застосовано.'
                    });
                }
                continue;
            }

            for (const finding of seo.findings) {
                this.pushFinding(state, target.uri, file, finding);
            }

            pages.push({
                uri: target.uri,
                label: target.label,
                title: seo.title,
                titleLine: seo.titleLine,
                description: seo.description,
                descriptionLine: seo.descriptionLine
            });

            if (index % 20 === 19) {
                await yieldToEventLoop();
            }
        }

        const meta: string[] = [];

        if (collected.mode === 'project') {
            meta.push(...this.projectMeta(collected));

            const firstTitle = new Map<string, string>();
            const firstDescription = new Map<string, string>();

            for (const page of pages) {
                const titleKey = page.title.trim().toLowerCase();
                const descriptionKey = page.description.trim().toLowerCase();

                if (titleKey) {
                    const first = firstTitle.get(titleKey);

                    if (first === undefined) {
                        firstTitle.set(titleKey, page.label);
                    } else {
                        this.pushFinding(state, page.uri, page.label, {
                            line: page.titleLine,
                            severity: 'medium',
                            message: `Заголовок title збігається зі сторінкою ${first}. У кожної сторінки має бути свій.`
                        });
                    }
                }

                if (descriptionKey) {
                    const first = firstDescription.get(descriptionKey);

                    if (first === undefined) {
                        firstDescription.set(descriptionKey, page.label);
                    } else {
                        this.pushFinding(state, page.uri, page.label, {
                            line: page.descriptionLine,
                            severity: 'medium',
                            message: `Опис meta description збігається зі сторінкою ${first}. У кожної сторінки має бути свій.`
                        });
                    }
                }
            }

            const robots = await vscode.workspace.findFiles('**/robots.txt', EXCLUDE_GLOB, 1);
            const sitemap = await vscode.workspace.findFiles('**/sitemap*.xml', EXCLUDE_GLOB, 1);

            if (robots.length === 0) {
                this.pushFinding(state, undefined, undefined, {
                    line: 0,
                    severity: 'low',
                    message: 'У проєкті не знайдено robots.txt (потрібен для публічного сайту).'
                });
            }

            if (sitemap.length === 0) {
                this.pushFinding(state, undefined, undefined, {
                    line: 0,
                    severity: 'low',
                    message: 'У проєкті не знайдено sitemap.xml (потрібен для публічного сайту).'
                });
            }

            if (fragments > 0) {
                meta.push(`Пропущено HTML-фрагментів без <html>/<head>: ${fragments}`);
            }
        } else {
            meta.push(...this.fileMeta(collected.targets[0], false));
        }

        this.sendReport(
            webview,
            'seo',
            'SEO-АНАЛІЗ',
            meta,
            state,
            collected.mode,
            'За перевіреними SEO-правилами зауважень не знайдено.',
            'Натисни на зауваження, щоб перейти до відповідного рядка. Аналіз статичний і перевіряє лише HTML: метатеги, які додаються скриптами (React Helmet, Next.js metadata), тут не видно.'
        );
    }

    // ==========================================
    // ПОМИЛКИ ЗБІРКИ (TYPESCRIPT І ESLINT)
    // ==========================================

    private async runBuildCheck(webview: vscode.Webview): Promise<void> {
        const folders = vscode.workspace.workspaceFolders;

        if (!folders || folders.length === 0) {
            this.postText(webview, 'Помилка: спочатку відкрий папку проєкту у VS Code.');
            return;
        }

        if (!vscode.workspace.isTrusted) {
            this.postText(
                webview,
                'Робочу область не позначено як довірену (Workspace Trust). Запуск TypeScript і ESLint виконує код із проєкту, тому спершу довірся цій папці.'
            );
            return;
        }

        await vscode.window.withProgress(
            {
                location: vscode.ProgressLocation.Window,
                title: 'Viktor Dev Assistant: перевірка збірки'
            },
            async () => {
                const state = this.createState();
                const meta: string[] = [];
                const seen = new Set<string>();

                const add = (
                    category: string,
                    finding: ToolFinding
                ): void => {
                    const key = [finding.file ?? '', finding.line, finding.message].join('|');

                    if (seen.has(key)) {
                        return;
                    }
                    seen.add(key);

                    if (!finding.file) {
                        this.pushFinding(state, undefined, undefined, {
                            line: 0,
                            severity: finding.severity,
                            message: finding.message,
                            category
                        });
                        return;
                    }

                    const uri = vscode.Uri.file(finding.file);

                    this.pushFinding(
                        state,
                        uri,
                        vscode.workspace.asRelativePath(uri, false),
                        {
                            line: Math.max(finding.line, 1),
                            severity: finding.severity,
                            message: finding.message,
                            category
                        }
                    );
                };

                for (const folder of folders) {
                    const folderPath = folder.uri.fsPath;
                    const prefix = folders.length > 1 ? `[${folder.name}] ` : '';

                    // ---------- TypeScript ----------
                    const projects = listTsProjects(folderPath);
                    const tsc = findNodeModuleFile(
                        folderPath,
                        path.join('typescript', 'bin', 'tsc')
                    );

                    if (projects.length === 0) {
                        meta.push(prefix + 'TypeScript: tsconfig.json не знайдено, перевірку пропущено.');
                    } else if (!tsc) {
                        meta.push(prefix + 'TypeScript: пакет typescript не встановлено (виконай npm install).');
                    } else {
                        let tsErrors = 0;
                        let tsWarnings = 0;

                        for (const project of projects) {
                            const result = await runNodeScript(
                                tsc,
                                ['--noEmit', '-p', project, '--pretty', 'false'],
                                folderPath,
                                180000
                            );

                            if (result.timedOut) {
                                meta.push(
                                    `${prefix}TypeScript: перевірку ${path.basename(project)} зупинено (занадто довго).`
                                );
                                continue;
                            }

                            const output = result.stdout + '\n' + result.stderr;
                            const parsed = parseTscOutput(output, folderPath);

                            for (const finding of parsed) {
                                if (finding.severity === 'high') {
                                    tsErrors++;
                                } else {
                                    tsWarnings++;
                                }
                                add('TypeScript', finding);
                            }

                            if (parsed.length === 0 && result.code !== 0 && output.trim()) {
                                meta.push(
                                    `${prefix}TypeScript: tsc завершився з помилкою: ${shorten(output.trim().split(/\r?\n/)[0], 160)}`
                                );
                            }
                        }

                        meta.push(
                            `${prefix}TypeScript: перевірено проєктів ${projects.length}, помилок ${tsErrors}, попереджень ${tsWarnings}`
                        );
                    }

                    // ---------- ESLint ----------
                    const eslintBin = findNodeModuleFile(
                        folderPath,
                        path.join('eslint', 'bin', 'eslint.js')
                    );

                    if (!eslintBin) {
                        meta.push(prefix + 'ESLint: пакет eslint не встановлено в проєкті.');
                        continue;
                    }

                    let major = 9;
                    const eslintPackage = findNodeModuleFile(
                        folderPath,
                        path.join('eslint', 'package.json')
                    );

                    if (eslintPackage) {
                        try {
                            const version = (
                                JSON.parse(fs.readFileSync(eslintPackage, 'utf8')) as {
                                    version?: string;
                                }
                            ).version;
                            major = Number((version ?? '9').split('.')[0]) || 9;
                        } catch {
                            major = 9;
                        }
                    }

                    const args = ['.', '--format', 'json'];

                    for (const ignored of ['node_modules', 'dist', 'build', 'out', '.next', 'coverage']) {
                        args.push('--ignore-pattern', ignored);
                    }

                    if (major < 9) {
                        args.push('--ext', '.js,.jsx,.ts,.tsx,.mjs,.cjs');
                    }

                    const lint = await runNodeScript(eslintBin, args, folderPath, 180000);

                    if (lint.timedOut) {
                        meta.push(prefix + 'ESLint: перевірку зупинено (занадто довго).');
                        continue;
                    }

                    let lintResults: EslintFileResult[] | undefined;

                    try {
                        const parsed: unknown = JSON.parse(lint.stdout);

                        if (Array.isArray(parsed)) {
                            lintResults = parsed as EslintFileResult[];
                        }
                    } catch {
                        lintResults = undefined;
                    }

                    if (!lintResults) {
                        const text = (lint.stderr + '\n' + lint.stdout).trim();

                        if (/couldn't find|no eslint configuration|eslint\.config|\.eslintrc/i.test(text)) {
                            meta.push(prefix + 'ESLint: не налаштовано (немає eslint.config.* чи .eslintrc*).');
                        } else {
                            meta.push(
                                `${prefix}ESLint: не вдалося виконати: ${shorten(text.split(/\r?\n/)[0] || 'невідома помилка', 160)}`
                            );
                        }
                        continue;
                    }

                    let lintErrors = 0;
                    let lintWarnings = 0;

                    for (const fileResult of lintResults) {
                        for (const issue of fileResult.messages) {
                            const isError = issue.severity === 2 || issue.fatal === true;

                            if (isError) {
                                lintErrors++;
                            } else {
                                lintWarnings++;
                            }

                            add('ESLint', {
                                file: fileResult.filePath,
                                line: issue.line ?? 1,
                                severity: isError ? 'high' : 'medium',
                                message: issue.ruleId
                                    ? `${issue.message} [${issue.ruleId}]`
                                    : issue.message
                            });
                        }
                    }

                    meta.push(`${prefix}ESLint: помилок ${lintErrors}, попереджень ${lintWarnings}`);
                }

                this.sendReport(
                    webview,
                    'build',
                    'ПОМИЛКИ ЗБІРКИ',
                    meta,
                    state,
                    'project',
                    'Помилок не знайдено.',
                    'Це результат реального запуску TypeScript (tsc --noEmit) та ESLint у твоєму проєкті. Натисни на зауваження, щоб перейти до рядка.'
                );
            }
        );
    }

    // ==========================================
    // GOOGLE PAGESPEED INSIGHTS
    // ==========================================

    private async sendInit(webview: vscode.Webview): Promise<void> {
        const url = this.context.globalState.get<string>('psiUrl') ?? '';
        const key = await this.context.secrets.get('psiKey');

        void webview.postMessage({ command: 'init', url, hasKey: Boolean(key) });
    }

    private async savePsiKey(webview: vscode.Webview, rawKey: unknown): Promise<void> {
        const current = await this.context.secrets.get('psiKey');
        const key = typeof rawKey === 'string' ? rawKey.trim() : '';

        if (key === '') {
            await this.context.secrets.delete('psiKey');
            void webview.postMessage({ command: 'psiKeyStatus', hasKey: false });
            return;
        }

        if (key.length > 200 || !/^[A-Za-z0-9_-]+$/.test(key)) {
            void webview.postMessage({
                command: 'psiKeyStatus',
                hasKey: Boolean(current),
                error: 'Ключ має недопустимі символи або задовгий.'
            });
            return;
        }

        await this.context.secrets.store('psiKey', key);
        void webview.postMessage({ command: 'psiKeyStatus', hasKey: true });
    }

    private async runPageSpeed(
        webview: vscode.Webview,
        rawUrl: string,
        strategy: 'mobile' | 'desktop'
    ): Promise<void> {
        const normalized = normalizePublicUrl(rawUrl);

        if (!normalized.ok) {
            this.postText(webview, normalized.error);
            return;
        }

        await this.context.globalState.update('psiUrl', rawUrl.trim());

        const key = await this.context.secrets.get('psiKey');

        const buildUrl = (withLocale: boolean): string => {
            const params = new URLSearchParams();

            params.set('url', normalized.url);
            params.set('strategy', strategy);

            for (const [category] of PSI_CATEGORIES) {
                params.append('category', category);
            }

            if (withLocale) {
                params.set('locale', 'uk');
            }

            if (key) {
                params.set('key', key);
            }

            return `${PSI_ENDPOINT}?${params.toString()}`;
        };

        await vscode.window.withProgress(
            {
                location: vscode.ProgressLocation.Window,
                title: 'Viktor Dev Assistant: PageSpeed'
            },
            async () => {
                let response: { status: number; body: unknown };

                try {
                    response = await httpsGetJson(buildUrl(true), 120000);

                    if (response.status === 400 && /locale/i.test(apiErrorMessage(response.body))) {
                        response = await httpsGetJson(buildUrl(false), 120000);
                    }
                } catch (error) {
                    this.postText(
                        webview,
                        `Не вдалося зв’язатися з Google PageSpeed: ${errorMessage(error)}`
                    );
                    return;
                }

                if (response.status !== 200) {
                    const apiMessage = apiErrorMessage(response.body);
                    const lines = [
                        `Google PageSpeed повернув помилку ${response.status}${apiMessage ? ': ' + apiMessage : '.'}`
                    ];

                    if (response.status === 429) {
                        lines.push(
                            '',
                            'Перевищено ліміт запитів. Спробуй пізніше або додай власний API-ключ у блоці «Ключ API».'
                        );
                    } else if (response.status === 400 || response.status === 500) {
                        lines.push(
                            '',
                            'Часто це означає, що Google не зміг відкрити сторінку. Перевір, що адреса публічна й сайт відповідає.'
                        );
                    } else if (response.status === 403) {
                        lines.push('', 'Перевір API-ключ: він має бути активний і мати доступ до PageSpeed Insights API.');
                    }

                    this.postText(webview, lines.join('\n'));
                    return;
                }

                const built = buildPageSpeedFindings(response.body);

                if (built.runtimeError) {
                    this.postText(
                        webview,
                        `Lighthouse не зміг перевірити сторінку: ${built.runtimeError}`
                    );
                    return;
                }

                if (built.scores.length === 0) {
                    this.postText(webview, 'Google повернув відповідь без результатів Lighthouse. Спробуй ще раз пізніше.');
                    return;
                }

                const state = this.createState();

                for (const finding of built.findings) {
                    this.pushFinding(state, undefined, undefined, finding);
                }

                const meta = [
                    `Адреса: ${built.finalUrl || normalized.url}`,
                    `Режим: ${strategy === 'mobile' ? 'мобільний' : 'комп’ютер'}`,
                    ...built.scores
                ];

                this.sendReport(
                    webview,
                    'pagespeed',
                    'PAGESPEED',
                    meta,
                    state,
                    'project',
                    'Google не знайшов зауважень у перевірених категоріях.',
                    'Дані від Google PageSpeed Insights (Lighthouse). Результати можуть трохи відрізнятися між запусками. Зауваження не відкриваються у файлах, бо стосуються опублікованої сторінки.'
                );
            }
        );
    }

    // ==========================================
    // ПЕРЕХІД ДО РЯДКА
    // ==========================================

    private async goToItem(target: unknown): Promise<void> {
        if (
            typeof target !== 'number' ||
            !Number.isInteger(target) ||
            target < 0 ||
            target >= this.navTargets.length
        ) {
            return;
        }

        const navTarget = this.navTargets[target];

        if (!Number.isInteger(navTarget.line) || navTarget.line < 1) {
            return;
        }

        try {
            const document = await vscode.workspace.openTextDocument(navTarget.uri);
            const editor = await vscode.window.showTextDocument(document);

            const targetLine = Math.min(navTarget.line - 1, document.lineCount - 1);
            const position = new vscode.Position(targetLine, 0);

            editor.selection = new vscode.Selection(position, position);

            editor.revealRange(
                new vscode.Range(position, position),
                vscode.TextEditorRevealType.InCenter
            );
        } catch (error) {
            void vscode.window.showErrorMessage(
                `Не вдалося перейти до рядка: ${errorMessage(error)}`
            );
        }
    }

    // ==========================================
    // АНАЛІЗ ПРОЄКТУ
    // ==========================================

    private async pathExists(uri: vscode.Uri): Promise<boolean> {
        try {
            await vscode.workspace.fs.stat(uri);
            return true;
        } catch {
            return false;
        }
    }

    private async readText(uri: vscode.Uri): Promise<string | undefined> {
        try {
            const bytes = await vscode.workspace.fs.readFile(uri);
            return Buffer.from(bytes).toString('utf8');
        } catch {
            return undefined;
        }
    }

    private async describeFolder(folder: vscode.WorkspaceFolder): Promise<string[]> {
        const lines: string[] = [];
        const join = (name: string): vscode.Uri =>
            vscode.Uri.joinPath(folder.uri, name);

        const packageText = await this.readText(join('package.json'));

        if (packageText !== undefined) {
            try {
                const pkg = JSON.parse(packageText) as {
                    name?: string;
                    version?: string;
                    scripts?: Record<string, string>;
                    dependencies?: Record<string, string>;
                    devDependencies?: Record<string, string>;
                    engines?: Record<string, string>;
                };

                const dependencies = pkg.dependencies ?? {};
                const devDependencies = pkg.devDependencies ?? {};
                const all: Record<string, string> = { ...dependencies, ...devDependencies };

                const known: Array<[string, string]> = [
                    ['react', 'React'],
                    ['next', 'Next.js'],
                    ['vue', 'Vue'],
                    ['nuxt', 'Nuxt'],
                    ['svelte', 'Svelte'],
                    ['@sveltejs/kit', 'SvelteKit'],
                    ['@angular/core', 'Angular'],
                    ['astro', 'Astro'],
                    ['vite', 'Vite'],
                    ['webpack', 'Webpack'],
                    ['express', 'Express'],
                    ['typescript', 'TypeScript'],
                    ['tailwindcss', 'Tailwind CSS'],
                    ['@supabase/supabase-js', 'Supabase'],
                    ['mysql2', 'MySQL'],
                    ['prisma', 'Prisma'],
                    ['eslint', 'ESLint'],
                    ['prettier', 'Prettier'],
                    ['vitest', 'Vitest'],
                    ['jest', 'Jest'],
                    ['@playwright/test', 'Playwright']
                ];

                const technologies = known
                    .filter(([dependency]) => dependency in all)
                    .map(([, label]) => label);

                if (pkg.engines && pkg.engines.vscode) {
                    technologies.unshift('Розширення VS Code');
                }

                lines.push(
                    `  Пакет: ${pkg.name ?? 'без назви'}${pkg.version ? '@' + pkg.version : ''}`
                );

                if (technologies.length > 0) {
                    lines.push(`  Технології: ${technologies.join(', ')}`);
                }

                lines.push(
                    `  Залежностей: ${Object.keys(dependencies).length}, для розробки: ${Object.keys(devDependencies).length}`
                );

                const scriptNames = Object.keys(pkg.scripts ?? {});

                if (scriptNames.length > 0) {
                    lines.push(`  Скрипти: ${scriptNames.join(', ')}`);
                }
            } catch {
                lines.push('  package.json знайдено, але він містить помилку формату.');
            }
        } else {
            lines.push('  package.json не знайдено.');
        }

        const locks: Array<[string, string]> = [
            ['package-lock.json', 'npm'],
            ['yarn.lock', 'Yarn'],
            ['pnpm-lock.yaml', 'pnpm'],
            ['bun.lockb', 'Bun']
        ];
        const foundLocks: string[] = [];

        for (const [file, manager] of locks) {
            if (await this.pathExists(join(file))) {
                foundLocks.push(manager);
            }
        }

        if (foundLocks.length === 1) {
            lines.push(`  Менеджер пакетів: ${foundLocks[0]}`);
        } else if (foundLocks.length > 1) {
            lines.push(
                `  ПОПЕРЕДЖЕННЯ: знайдено кілька lock-файлів (${foundLocks.join(', ')}). Залиш один менеджер пакетів.`
            );
        }

        const checks: Array<[string[], string]> = [
            [['README.md', 'readme.md'], 'README'],
            [['.gitignore'], '.gitignore'],
            [['LICENSE', 'LICENSE.md', 'LICENSE.txt'], 'LICENSE'],
            [['tsconfig.json'], 'tsconfig.json']
        ];
        const present: string[] = [];
        const missing: string[] = [];

        for (const [names, label] of checks) {
            let exists = false;

            for (const name of names) {
                if (await this.pathExists(join(name))) {
                    exists = true;
                    break;
                }
            }

            (exists ? present : missing).push(label);
        }

        lines.push(`  Є: ${present.length > 0 ? present.join(', ') : 'нічого з перевірених'}`);

        if (missing.length > 0) {
            lines.push(`  Немає: ${missing.join(', ')}`);
        }

        return lines;
    }

    private isIgnoredByGitignore(fileName: string, gitignore: string): boolean {
        for (const rawLine of gitignore.split(/\r?\n/)) {
            const line = rawLine.trim();

            if (!line || line.startsWith('#') || line.startsWith('!')) {
                continue;
            }

            const pattern = line.replace(/^\//, '').replace(/\/$/, '');
            const source = pattern
                .replace(/[.+^${}()|[\]\\]/g, '\\$&')
                .replace(/\*/g, '.*');

            if (new RegExp('^' + source + '$').test(fileName)) {
                return true;
            }
        }

        return false;
    }

    private async analyzeProject(webview: vscode.Webview): Promise<void> {
        const workspaceFolders = vscode.workspace.workspaceFolders;

        if (!workspaceFolders || workspaceFolders.length === 0) {
            this.postText(webview, 'Помилка: спочатку відкрий папку проєкту у VS Code.');
            return;
        }

        const files = await vscode.workspace.findFiles(
            '**/*',
            EXCLUDE_GLOB,
            MAX_PROJECT_SCAN
        );

        const extensions: Record<string, number> = {};
        const warnings: string[] = [];

        for (const file of files) {
            const fileName = path.basename(file.fsPath);

            const extension =
                path.extname(fileName).slice(1).toLowerCase() ||
                (fileName.startsWith('.') && fileName.indexOf('.', 1) === -1
                    ? fileName.slice(1).toLowerCase()
                    : 'без розширення');

            extensions[extension] = (extensions[extension] || 0) + 1;
        }

        const sortedExtensions = Object.entries(extensions).sort(
            (a, b) => b[1] - a[1]
        );
        const topExtensions = sortedExtensions.slice(0, 15);

        const extensionReport = topExtensions
            .map(([extension, count]) => {
                const label =
                    extension === 'без розширення' ? extension : `.${extension}`;
                return `  ${label}: ${count}`;
            })
            .join('\n');

        const hiddenTypes = sortedExtensions.length - topExtensions.length;

        const envPattern = /^\.env(?:\..+)?$/;
        const envExamplePattern = /\.(?:example|sample|template|dist)$/i;
        const gitignoreCache = new Map<string, string>();

        for (const file of files) {
            const fileName = path.basename(file.fsPath);

            if (!envPattern.test(fileName) || envExamplePattern.test(fileName)) {
                continue;
            }

            const folder = vscode.workspace.getWorkspaceFolder(file);

            if (!folder) {
                continue;
            }

            const key = folder.uri.toString();

            if (!gitignoreCache.has(key)) {
                gitignoreCache.set(
                    key,
                    (await this.readText(vscode.Uri.joinPath(folder.uri, '.gitignore'))) ?? ''
                );
            }

            if (!this.isIgnoredByGitignore(fileName, gitignoreCache.get(key) ?? '')) {
                warnings.push(
                    `Файл ${vscode.workspace.asRelativePath(file, false)} не вказано в .gitignore. Можливий витік секретів (перевірено лише .gitignore у корені).`
                );
            }
        }

        const report: string[] = [
            'АНАЛІЗ ПРОЄКТУ',
            '==============================',
            `Назва: ${workspaceFolders[0].name}`,
            `Кількість кореневих папок: ${workspaceFolders.length}`,
            `Знайдено файлів: ${files.length}${files.length >= MAX_PROJECT_SCAN ? ' (досягнуто ліміт перевірки, реальна кількість більша)' : ''}`,
            ''
        ];

        for (const folder of workspaceFolders) {
            report.push(
                workspaceFolders.length > 1
                    ? `КОРЕНЕВА ПАПКА: ${folder.name}`
                    : 'СТЕК ТА СТРУКТУРА',
                '=============================='
            );
            report.push(...(await this.describeFolder(folder)), '');
        }

        report.push(
            'ФАЙЛИ ЗА РОЗШИРЕННЯМИ',
            '==============================',
            extensionReport || 'Файлів не знайдено.'
        );

        if (hiddenTypes > 0) {
            report.push(`  ...і ще типів файлів: ${hiddenTypes}`);
        }

        if (warnings.length > 0) {
            report.push('', 'ПОПЕРЕДЖЕННЯ', '==============================');

            for (const warning of warnings) {
                report.push(`  ${warning}`);
            }
        }

        report.push('', 'Аналіз завершено.');

        this.postText(webview, report.join('\n'));
    }

    // ==========================================
    // ІНТЕРФЕЙС БІЧНОЇ ПАНЕЛІ
    // ==========================================

    private getNonce(): string {
        return crypto.randomBytes(16).toString('hex');
    }

    private getHtml(): string {
        const nonce = this.getNonce();

        return `<!DOCTYPE html>
<html lang="uk">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}';">

    <style nonce="${nonce}">
        * {
            box-sizing: border-box;
        }

        [hidden] {
            display: none !important;
        }

        body {
            padding: 14px 14px 28px;
            color: var(--vscode-foreground);
            font-family: var(--vscode-font-family);
            font-size: var(--vscode-font-size);
        }

        button {
            font: inherit;
            color: inherit;
        }

        button:focus-visible {
            outline: 1px solid var(--vscode-focusBorder);
            outline-offset: 1px;
        }

        .brand {
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .logo {
            flex: none;
            width: 36px;
            height: 36px;
            display: grid;
            place-items: center;
            border-radius: 10px;
            font-weight: 700;
            letter-spacing: 0.5px;
            color: var(--vscode-button-foreground);
            background: linear-gradient(135deg, var(--vscode-button-background), var(--vscode-textLink-foreground));
        }

        .title {
            margin: 0;
            font-size: 15px;
            line-height: 1.2;
        }

        .subtitle {
            margin: 2px 0 0;
            font-size: 11.5px;
            color: var(--vscode-descriptionForeground);
        }

        .block {
            margin-top: 18px;
        }

        .block-label {
            margin-bottom: 6px;
            font-size: 10.5px;
            font-weight: 600;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            color: var(--vscode-descriptionForeground);
        }

        .segmented {
            display: flex;
            gap: 2px;
            padding: 3px;
            border-radius: 9px;
            border: 1px solid var(--vscode-panel-border);
            background: var(--vscode-input-background);
        }

        .segmented button {
            flex: 1;
            margin: 0;
            padding: 5px 4px;
            border: 0;
            border-radius: 6px;
            background: transparent;
            font-size: 11.5px;
            cursor: pointer;
        }

        .segmented button:hover {
            background: var(--vscode-list-hoverBackground);
        }

        .segmented button[aria-checked="true"] {
            background: var(--vscode-button-background);
            color: var(--vscode-button-foreground);
        }

        .tools {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 8px;
        }

        .tool {
            display: flex;
            flex-direction: column;
            align-items: flex-start;
            gap: 3px;
            margin: 0;
            padding: 10px;
            text-align: left;
            border-radius: 10px;
            border: 1px solid var(--vscode-panel-border);
            background: var(--vscode-editor-background);
            cursor: pointer;
            transition: border-color 0.15s ease, transform 0.15s ease, background 0.15s ease;
        }

        .tool:hover:not(:disabled) {
            border-color: var(--vscode-focusBorder);
            background: var(--vscode-list-hoverBackground);
            transform: translateY(-1px);
        }

        .tool:disabled {
            opacity: 0.55;
            cursor: default;
        }

        .tool svg {
            margin-bottom: 4px;
            color: var(--vscode-textLink-foreground);
        }

        .tool-name {
            font-weight: 600;
            line-height: 1.25;
        }

        .tool-hint {
            font-size: 11px;
            color: var(--vscode-descriptionForeground);
        }

        .field {
            display: block;
            width: 100%;
            margin: 0;
            padding: 7px 9px;
            border-radius: 8px;
            border: 1px solid var(--vscode-input-border, var(--vscode-panel-border));
            background: var(--vscode-input-background);
            color: var(--vscode-input-foreground);
            font: inherit;
        }

        .field::placeholder {
            color: var(--vscode-input-placeholderForeground);
        }

        .field:focus {
            outline: 1px solid var(--vscode-focusBorder);
            outline-offset: -1px;
        }

        .segmented-gap {
            margin-top: 8px;
        }

        .key-box {
            margin-top: 10px;
            font-size: 11.5px;
        }

        .key-box summary {
            margin-bottom: 8px;
            cursor: pointer;
            color: var(--vscode-descriptionForeground);
        }

        .key-actions {
            display: flex;
            gap: 6px;
            margin-top: 8px;
        }

        .small {
            margin: 0;
            padding: 4px 10px;
            border-radius: 6px;
            border: 1px solid var(--vscode-panel-border);
            background: var(--vscode-editor-background);
            font-size: 11.5px;
            cursor: pointer;
        }

        .small:hover {
            background: var(--vscode-list-hoverBackground);
        }

        .key-status {
            margin-top: 6px;
            min-height: 1em;
            color: var(--vscode-descriptionForeground);
        }

        .result {
            margin-top: 20px;
            animation: appear 0.18s ease-out;
        }

        @keyframes appear {
            from {
                opacity: 0;
                transform: translateY(4px);
            }
            to {
                opacity: 1;
                transform: none;
            }
        }

        @keyframes slide {
            from {
                transform: translateX(-100%);
            }
            to {
                transform: translateX(260%);
            }
        }

        .bar {
            position: relative;
            height: 3px;
            margin-top: 10px;
            overflow: hidden;
            border-radius: 2px;
            background: var(--vscode-panel-border);
        }

        .bar::after {
            content: '';
            position: absolute;
            top: 0;
            bottom: 0;
            left: 0;
            width: 40%;
            background: var(--vscode-progressBar-background);
            animation: slide 1s ease-in-out infinite;
        }

        .plain {
            padding: 10px 12px;
            border-radius: 8px;
            border-left: 3px solid var(--vscode-focusBorder);
            background: var(--vscode-textBlockQuote-background);
            font-family: var(--vscode-editor-font-family);
            font-size: 12px;
            line-height: 1.6;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
        }

        .report-title {
            margin: 0 0 8px;
            font-size: 13px;
            letter-spacing: 0.04em;
        }

        .meta {
            margin-bottom: 12px;
            font-size: 11.5px;
            line-height: 1.55;
            color: var(--vscode-descriptionForeground);
            overflow-wrap: anywhere;
        }

        .chips {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 6px;
            margin-bottom: 12px;
        }

        .chip {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            margin: 0;
            padding: 3px 9px;
            border-radius: 999px;
            border: 1px solid var(--vscode-panel-border);
            background: var(--vscode-editor-background);
            font-size: 11px;
            cursor: pointer;
        }

        .chip::before {
            content: '';
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: var(--vscode-descriptionForeground);
        }

        .chip.high::before {
            background: var(--vscode-errorForeground);
        }

        .chip.medium::before {
            background: var(--vscode-editorWarning-foreground);
        }

        .chip.low::before {
            background: var(--vscode-textLink-foreground);
        }

        .chip[aria-pressed="false"] {
            opacity: 0.45;
        }

        .total {
            margin-left: auto;
            font-size: 11px;
            color: var(--vscode-descriptionForeground);
        }

        .item {
            display: block;
            width: 100%;
            margin: 0 0 7px;
            padding: 9px 10px 9px 12px;
            text-align: left;
            border-radius: 8px;
            border: 1px solid var(--vscode-panel-border);
            border-left: 3px solid var(--vscode-panel-border);
            background: var(--vscode-editor-background);
            overflow-wrap: anywhere;
        }

        button.item {
            cursor: pointer;
        }

        button.item:hover {
            background: var(--vscode-list-hoverBackground);
        }

        .item.high {
            border-left-color: var(--vscode-errorForeground);
        }

        .item.medium {
            border-left-color: var(--vscode-editorWarning-foreground);
        }

        .item.low {
            border-left-color: var(--vscode-textLink-foreground);
        }

        .item-head {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 6px;
        }

        .level {
            font-size: 10.5px;
            font-weight: 700;
            letter-spacing: 0.05em;
        }

        .item.high .level {
            color: var(--vscode-errorForeground);
        }

        .item.medium .level {
            color: var(--vscode-editorWarning-foreground);
        }

        .item.low .level {
            color: var(--vscode-textLink-foreground);
        }

        .loc {
            padding: 1px 6px;
            border-radius: 4px;
            font-family: var(--vscode-editor-font-family);
            font-size: 11px;
            color: var(--vscode-textPreformat-foreground);
            background: var(--vscode-textCodeBlock-background);
        }

        .msg {
            display: block;
            margin-top: 4px;
            line-height: 1.45;
            white-space: pre-line;
        }

        .empty {
            padding: 10px 12px;
            border-radius: 8px;
            background: var(--vscode-textBlockQuote-background);
        }

        .note {
            margin: 14px 0 0;
            font-size: 11px;
            line-height: 1.5;
            color: var(--vscode-descriptionForeground);
        }

        @media (prefers-reduced-motion: reduce) {
            .tool {
                transition: none;
            }

            .tool:hover:not(:disabled) {
                transform: none;
            }

            .result {
                animation: none;
            }

            .bar::after {
                animation: none;
                width: 100%;
            }
        }
    </style>
</head>

<body>
    <header class="brand">
        <div class="logo" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="24" height="24" fill="none" aria-hidden="true">
                <path d="M7.2 2.8H16.8L21.2 7.2V16.8L16.8 21.2H7.2L2.8 16.8V7.2L7.2 2.8Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/>
                <path d="M9 9L6 12L9 15" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>
                <path d="M15 9L18 12L15 15" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>
                <path d="M13.5 8L10.5 16" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>
                <path d="M18.2 3.2V5.8M16.9 4.5H19.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>
            </svg>
        </div>
        <div>
            <h1 class="title">Viktor Dev Assistant</h1>
            <p class="subtitle">Локальний помічник для розробки</p>
        </div>
    </header>

    <section class="block" aria-labelledby="scopeLabel">
        <div class="block-label" id="scopeLabel">Область перевірки</div>
        <div class="segmented" role="radiogroup" aria-labelledby="scopeLabel">
            <button type="button" role="radio" aria-checked="true" data-scope="auto" title="Поточний файл, а якщо його тип не підтримується, то весь проєкт">Авто</button>
            <button type="button" role="radio" aria-checked="false" data-scope="file" title="Лише відкритий файл">Файл</button>
            <button type="button" role="radio" aria-checked="false" data-scope="project" title="Усі підтримувані файли проєкту">Проєкт</button>
        </div>
    </section>

    <section class="block" aria-label="Інструменти">
        <div class="tools">
            <button class="tool" type="button" data-command="analyzeProject">
                <svg viewBox="0 0 16 16" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1.5 4.5a1 1 0 0 1 1-1h3.2l1.3 1.5h6.5a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-11a1 1 0 0 1-1-1z"/></svg>
                <span class="tool-name">Аналіз проєкту</span>
                <span class="tool-hint">Структура і стек</span>
            </button>

            <button class="tool" type="button" data-command="analyzeCode">
                <svg viewBox="0 0 16 16" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5.5 4.5 2 8l3.5 3.5M10.5 4.5 14 8l-3.5 3.5"/></svg>
                <span class="tool-name">Аналіз коду</span>
                <span class="tool-hint">Якість і діагностика</span>
            </button>

            <button class="tool" type="button" data-command="analyzeSecurity">
                <svg viewBox="0 0 16 16" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 1.5 13 3.5v4c0 3-2.1 5.4-5 7-2.9-1.6-5-4-5-7v-4z"/><path d="m5.8 8 1.5 1.5 3-3"/></svg>
                <span class="tool-name">Перевірка безпеки</span>
                <span class="tool-hint">Ризики та секрети</span>
            </button>

            <button class="tool" type="button" data-command="analyzeSeo">
                <svg viewBox="0 0 16 16" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7" cy="7" r="4.5"/><path d="m10.5 10.5 3.5 3.5"/></svg>
                <span class="tool-name">SEO-аналіз</span>
                <span class="tool-hint">Теги і заголовки</span>
            </button>

            <button class="tool" type="button" data-command="analyzeBuild">
                <svg viewBox="0 0 16 16" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="1.5" y="2.5" width="13" height="11" rx="1.5"/><path d="m4.5 6.5 2 1.5-2 1.5M8.5 10h3"/></svg>
                <span class="tool-name">Помилки збірки</span>
                <span class="tool-hint">TypeScript і ESLint</span>
            </button>

            <button class="tool" type="button" data-command="analyzePageSpeed">
                <svg viewBox="0 0 16 16" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.5 11.5a5.5 5.5 0 1 1 11 0"/><path d="m8 11 2.5-3.5"/><circle cx="8" cy="11" r="0.8"/></svg>
                <span class="tool-name">PageSpeed</span>
                <span class="tool-hint">Швидкість сайту</span>
            </button>
        </div>
    </section>

    <section class="block" aria-labelledby="psiLabel">
        <div class="block-label" id="psiLabel">Адреса сайту для PageSpeed</div>
        <input class="field" id="psiUrl" type="text" inputmode="url" spellcheck="false" autocomplete="off" placeholder="https://мій-сайт.vercel.app" aria-labelledby="psiLabel">

        <div class="segmented segmented-gap" role="radiogroup" aria-label="Режим перевірки">
            <button type="button" role="radio" aria-checked="true" data-strategy="mobile">Мобільний</button>
            <button type="button" role="radio" aria-checked="false" data-strategy="desktop">Комп’ютер</button>
        </div>

        <details class="key-box">
            <summary>Ключ API (необов’язково)</summary>
            <input class="field" id="psiKey" type="password" spellcheck="false" autocomplete="off" placeholder="Вставити ключ Google API" aria-label="Ключ Google API">
            <div class="key-actions">
                <button class="small" type="button" id="psiKeySave">Зберегти</button>
                <button class="small" type="button" id="psiKeyClear">Видалити</button>
            </div>
            <div class="key-status" id="psiKeyStatus" aria-live="polite"></div>
        </details>
    </section>

    <div id="result" class="result" aria-live="polite" hidden></div>

    <script nonce="${nonce}">
        (function () {
            const vscode = acquireVsCodeApi();
            const result = document.getElementById('result');
            const toolButtons = Array.from(document.querySelectorAll('[data-command]'));
            const scopeButtons = Array.from(document.querySelectorAll('[data-scope]'));

            const loadingText = {
                analyzeProject: 'Аналізуємо проєкт...',
                analyzeCode: 'Аналізуємо код...',
                analyzeSecurity: 'Перевіряємо безпеку...',
                analyzeSeo: 'Виконуємо SEO-аналіз...',
                analyzeBuild: 'Запускаємо TypeScript і ESLint (це може тривати до хвилини)...',
                analyzePageSpeed: 'Чекаємо відповідь Google PageSpeed (до двох хвилин)...'
            };

            const urlInput = document.getElementById('psiUrl');
            const keyInput = document.getElementById('psiKey');
            const keyStatus = document.getElementById('psiKeyStatus');
            const strategyButtons = Array.from(document.querySelectorAll('[data-strategy]'));

            let scope = 'auto';
            let strategy = 'mobile';
            let busy = false;

            function saveState() {
                vscode.setState({ scope: scope, strategy: strategy });
            }

            function setStrategy(value, save) {
                if (value !== 'mobile' && value !== 'desktop') {
                    return;
                }

                strategy = value;

                strategyButtons.forEach(function (button) {
                    button.setAttribute('aria-checked', button.dataset.strategy === strategy ? 'true' : 'false');
                });

                if (save) {
                    saveState();
                }
            }

            function setKeyStatus(hasKey, error) {
                if (error) {
                    keyStatus.textContent = error;
                } else {
                    keyStatus.textContent = hasKey
                        ? 'Ключ збережено у захищеному сховищі VS Code.'
                        : 'Ключ не задано. Для рідких перевірок він не обов’язковий.';
                }
            }

            function el(tag, className, text) {
                const node = document.createElement(tag);

                if (className) {
                    node.className = className;
                }
                if (text !== undefined) {
                    node.textContent = text;
                }

                return node;
            }

            function capitalize(text) {
                return text.charAt(0).toUpperCase() + text.slice(1).toLowerCase();
            }

            function setScope(value, save) {
                if (value !== 'auto' && value !== 'file' && value !== 'project') {
                    return;
                }

                scope = value;

                scopeButtons.forEach(function (button) {
                    button.setAttribute('aria-checked', button.dataset.scope === scope ? 'true' : 'false');
                });

                if (save) {
                    saveState();
                }
            }

            function setBusy(value) {
                busy = value;
                result.setAttribute('aria-busy', value ? 'true' : 'false');

                toolButtons.forEach(function (button) {
                    button.disabled = value;
                });
            }

            function showLoading(text) {
                result.hidden = false;
                result.replaceChildren();
                result.appendChild(el('div', 'meta', text));
                result.appendChild(el('div', 'bar'));
            }

            function renderText(text) {
                result.hidden = false;
                result.replaceChildren();
                result.appendChild(el('div', 'plain', String(text)));
            }

            function renderReport(msg) {
                result.hidden = false;
                result.replaceChildren();

                result.appendChild(el('h2', 'report-title', msg.title));

                const meta = el('div', 'meta');
                msg.meta.forEach(function (line) {
                    meta.appendChild(el('div', '', line));
                });
                result.appendChild(meta);

                const chips = el('div', 'chips');
                const list = el('div', 'items');
                const hiddenSeverity = { high: false, medium: false, low: false };

                ['high', 'medium', 'low'].forEach(function (severity) {
                    const chip = el('button', 'chip ' + severity, capitalize(msg.labels[severity]) + ': ' + msg.totals[severity]);
                    chip.type = 'button';
                    chip.setAttribute('aria-pressed', 'true');

                    chip.addEventListener('click', function () {
                        hiddenSeverity[severity] = !hiddenSeverity[severity];
                        chip.setAttribute('aria-pressed', hiddenSeverity[severity] ? 'false' : 'true');

                        list.querySelectorAll('[data-severity="' + severity + '"]').forEach(function (node) {
                            node.hidden = hiddenSeverity[severity];
                        });
                    });

                    chips.appendChild(chip);
                });

                chips.appendChild(el('span', 'total', 'Усього: ' + msg.totals.total));
                result.appendChild(chips);

                if (msg.items.length === 0) {
                    result.appendChild(el('div', 'empty', msg.emptyText));
                }

                msg.items.forEach(function (item, index) {
                    const clickable = item.target >= 0;
                    const node = el(clickable ? 'button' : 'div', 'item ' + item.severity);
                    node.dataset.severity = item.severity;

                    if (clickable) {
                        node.type = 'button';
                        node.addEventListener('click', function () {
                            vscode.postMessage({ command: 'goToItem', target: item.target });
                        });
                    }

                    const head = el('span', 'item-head');
                    head.appendChild(el('span', 'level', (index + 1) + '. ' + msg.labels[item.severity]));

                    if (item.line > 0) {
                        head.appendChild(el('span', 'loc', (item.file ? item.file + ':' : 'Рядок ') + item.line));
                    }

                    node.appendChild(head);
                    node.appendChild(el('span', 'msg', (item.category ? item.category + ': ' : '') + item.message));
                    list.appendChild(node);
                });

                result.appendChild(list);
                result.appendChild(el('p', 'note', msg.note));
            }

            toolButtons.forEach(function (button) {
                button.addEventListener('click', function () {
                    if (busy) {
                        return;
                    }

                    const command = button.dataset.command;
                    let payload = { command: command, scope: scope };

                    if (command === 'analyzePageSpeed') {
                        const address = urlInput.value.trim();

                        if (!address) {
                            renderText('Введи адресу сайту у полі PageSpeed (наприклад, https://мій-сайт.vercel.app).');
                            urlInput.focus();
                            return;
                        }

                        payload = { command: command, url: address, strategy: strategy };
                    }

                    setBusy(true);
                    showLoading(loadingText[command] || 'Виконуємо аналіз...');
                    vscode.postMessage(payload);
                });
            });

            urlInput.addEventListener('keydown', function (event) {
                if (event.key === 'Enter') {
                    document.querySelector('[data-command="analyzePageSpeed"]').click();
                }
            });

            strategyButtons.forEach(function (button) {
                button.addEventListener('click', function () {
                    setStrategy(button.dataset.strategy, true);
                });
            });

            document.getElementById('psiKeySave').addEventListener('click', function () {
                vscode.postMessage({ command: 'savePsiKey', key: keyInput.value });
                keyInput.value = '';
            });

            document.getElementById('psiKeyClear').addEventListener('click', function () {
                vscode.postMessage({ command: 'savePsiKey', key: '' });
                keyInput.value = '';
            });

            scopeButtons.forEach(function (button) {
                button.addEventListener('click', function () {
                    setScope(button.dataset.scope, true);
                });
            });

            window.addEventListener('message', function (event) {
                const msg = event.data;

                if (!msg || typeof msg !== 'object') {
                    return;
                }

                if (msg.command === 'report') {
                    setBusy(false);
                    renderReport(msg);
                } else if (msg.command === 'text') {
                    setBusy(false);
                    renderText(msg.text);
                } else if (msg.command === 'init') {
                    if (typeof msg.url === 'string' && !urlInput.value) {
                        urlInput.value = msg.url;
                    }
                    setKeyStatus(Boolean(msg.hasKey), '');
                } else if (msg.command === 'psiKeyStatus') {
                    setKeyStatus(Boolean(msg.hasKey), typeof msg.error === 'string' ? msg.error : '');
                }
            });

            const saved = vscode.getState();

            if (saved && typeof saved.scope === 'string') {
                setScope(saved.scope, false);
            }

            if (saved && typeof saved.strategy === 'string') {
                setStrategy(saved.strategy, false);
            }

            setKeyStatus(false, '');
            vscode.postMessage({ command: 'ready' });
        })();
    </script>
</body>
</html>`;
    }
}

// ==========================================
// АКТИВАЦІЯ РОЗШИРЕННЯ
// ==========================================

export function activate(context: vscode.ExtensionContext): void {
    console.log('Viktor Dev Assistant activated');

    const provider = new ViktorAssistantProvider(context);

    provider.trackEditor(vscode.window.activeTextEditor);

    context.subscriptions.push(
        vscode.window.onDidChangeActiveTextEditor(editor => {
            provider.trackEditor(editor);
        }),
        vscode.window.registerWebviewViewProvider(
            ViktorAssistantProvider.viewType,
            provider,
            { webviewOptions: { retainContextWhenHidden: true } }
        )
    );
}

export function deactivate(): void { }