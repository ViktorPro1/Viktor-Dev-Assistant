import * as vscode from 'vscode';
import * as path from 'path';

type SecurityLevel = 'high' | 'medium' | 'low';

interface SecurityIssue {
    line: number;
    severity: SecurityLevel;
    message: string;
}

class ViktorAssistantProvider implements vscode.WebviewViewProvider {
    public static readonly viewType = 'viktorDevAssistant.main';

    private securityDocumentUri: vscode.Uri | undefined;

    resolveWebviewView(webviewView: vscode.WebviewView): void {
        webviewView.webview.options = {
            enableScripts: true,
            localResourceRoots: []
        };

        webviewView.webview.html = this.getHtml();

        webviewView.webview.onDidReceiveMessage(async (message) => {
            if (message.command === 'analyzeProject') {
                await this.analyzeProject(webviewView.webview);
            }

            if (message.command === 'analyzeCode') {
                await this.analyzeCode(webviewView.webview);
            }

            if (message.command === 'analyzeSecurity') {
                await this.analyzeSecurity(webviewView.webview);
            }

            if (message.command === 'goToSecurityLine') {
                await this.goToSecurityLine(message.line);
            }

            if (message.command === 'showMessage') {
                vscode.window.showInformationMessage(
                    `${message.action}: функція буде реалізована пізніше.`
                );
            }
        });
    }

    // ==========================================
    // АНАЛІЗ ВІДКРИТОГО ФАЙЛУ
    // ==========================================

    private async analyzeCode(webview: vscode.Webview): Promise<void> {
        const editor = vscode.window.activeTextEditor;

        if (!editor) {
            webview.postMessage({
                command: 'analysisResult',
                text: 'Помилка: спочатку відкрий файл для аналізу.'
            });
            return;
        }

        const document = editor.document;
        const code = document.getText();
        const diagnostics = vscode.languages.getDiagnostics(document.uri);

        const jsLanguages = [
            'javascript',
            'javascriptreact',
            'typescript',
            'typescriptreact'
        ];

        const htmlIssues = document.languageId === 'html'
            ? this.analyzeHtml(code)
            : [];

        const jsIssues = jsLanguages.includes(document.languageId)
            ? this.analyzeJavaScript(code)
            : [];

        const cssIssues = document.languageId === 'css'
            ? this.analyzeCss(code)
            : [];

        const report = [
            'АНАЛІЗ КОДУ',
            '==============================',
            `Файл: ${path.basename(document.fileName)}`,
            `Мова: ${document.languageId}`,
            `Кількість рядків: ${document.lineCount}`,
            `Кількість символів: ${code.length}`,
            '',
            'ДІАГНОСТИКА VS CODE',
            '==============================',
            `Усього зауважень: ${diagnostics.length}`,
            `Помилки: ${diagnostics.filter(d => d.severity === vscode.DiagnosticSeverity.Error).length}`,
            `Попередження: ${diagnostics.filter(d => d.severity === vscode.DiagnosticSeverity.Warning).length}`,
            '',
            'ВЛАСНИЙ HTML-АНАЛІЗ',
            '==============================',
            htmlIssues.length > 0
                ? htmlIssues.map((issue, index) => `${index + 1}. ${issue}`).join('\n')
                : document.languageId === 'html'
                    ? 'Зауважень за перевіреними HTML-правилами не знайдено.'
                    : 'HTML-перевірку пропущено: відкритий файл не є HTML.',
            '',
            'ВЛАСНИЙ JAVASCRIPT / TYPESCRIPT АНАЛІЗ',
            '==============================',
            jsIssues.length > 0
                ? jsIssues.map((issue, index) => `${index + 1}. ${issue}`).join('\n')
                : jsLanguages.includes(document.languageId)
                    ? 'Зауважень за перевіреними правилами не знайдено.'
                    : 'Перевірку пропущено: відкритий файл не є JavaScript або TypeScript.',
            '',
            'ВЛАСНИЙ CSS-АНАЛІЗ',
            '==============================',
            cssIssues.length > 0
                ? cssIssues.map((issue, index) => `${index + 1}. ${issue}`).join('\n')
                : document.languageId === 'css'
                    ? 'Зауважень за перевіреними CSS-правилами не знайдено.'
                    : 'CSS-перевірку пропущено: відкритий файл не є CSS.',
            '',
            'Аналіз завершено.'
        ].join('\n');

        webview.postMessage({
            command: 'analysisResult',
            text: report
        });
    }

    // ==========================================
    // HTML-АНАЛІЗАТОР
    // ==========================================

    private analyzeHtml(code: string): string[] {
        const issues: string[] = [];

        if (!/<html\b[^>]*\blang\s*=/i.test(code)) {
            issues.push('Відсутній атрибут lang у тегу <html>.');
        }

        if (!/<meta\b[^>]*\bcharset\s*=/i.test(code)) {
            issues.push('Не вказано кодування документа через meta charset.');
        }

        if (!/<meta\b(?=[^>]*\bname\s*=\s*["']viewport["'])[^>]*>/i.test(code)) {
            issues.push('Відсутній meta viewport для адаптивного відображення.');
        }

        const titleMatch = code.match(
            /<title\b[^>]*>([\s\S]*?)<\/title>/i
        );

        if (!titleMatch || !titleMatch[1].trim()) {
            issues.push('Відсутній або порожній тег title.');
        }

        const images = code.match(/<img\b[^>]*>/gi) || [];

        images.forEach((img, index) => {
            if (!/\balt\s*=/i.test(img)) {
                issues.push(`Зображення №${index + 1} не має атрибута alt.`);
            }
        });

        return issues;
    }

    // ==========================================
    // JAVASCRIPT / TYPESCRIPT АНАЛІЗАТОР
    // ==========================================

    private analyzeJavaScript(code: string): string[] {
        const issues: string[] = [];

        if (/\bconsole\.log\s*\(/.test(code)) {
            issues.push(
                'Знайдено console.log(). Перевір, чи потрібно залишати його в коді.'
            );
        }

        if (/\bdebugger\s*;?/.test(code)) {
            issues.push(
                'Знайдено debugger. Видали точку зупинки перед релізом.'
            );
        }

        if (/\beval\s*\(/.test(code)) {
            issues.push(
                'Знайдено eval(). Ця конструкція може створювати ризики безпеки.'
            );
        }

        if (/\.\s*innerHTML\s*=/.test(code)) {
            issues.push(
                'Знайдено присвоєння innerHTML. Перевір джерело HTML на ризик XSS.'
            );
        }

        if (/catch\s*(?:\([^)]*\))?\s*\{\s*\}/.test(code)) {
            issues.push(
                'Знайдено порожній блок catch. Помилки можуть залишатися непоміченими.'
            );
        }

        return issues;
    }

    // ==========================================
    // CSS-АНАЛІЗАТОР
    // ==========================================

    private analyzeCss(code: string): string[] {
        const issues: string[] = [];
        const css = this.removeCssComments(code);

        const importantMatches = css.match(/!important\b/gi) || [];

        if (importantMatches.length > 0) {
            issues.push(
                `Знайдено !important: ${importantMatches.length}. Перевір, чи можна обійтися без примусового пріоритету.`
            );
        }

        const blocks: Array<{
            selector: string;
            body: string;
        }> = [];

        const stack: Array<{
            selector: string;
            openIndex: number;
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

                if (char === quote) {
                    quote = null;
                }

                continue;
            }

            if (char === '"' || char === "'") {
                quote = char;
                continue;
            }

            if (char === '{') {
                const selector = css
                    .slice(segmentStart, i)
                    .trim();

                stack.push({
                    selector,
                    openIndex: i
                });

                segmentStart = i + 1;
                continue;
            }

            if (char === ';') {
                segmentStart = i + 1;
                continue;
            }

            if (char === '}') {
                const currentBlock = stack.pop();

                if (currentBlock) {
                    const body = css.slice(
                        currentBlock.openIndex + 1,
                        i
                    );

                    if (
                        currentBlock.selector &&
                        !currentBlock.selector.startsWith('@')
                    ) {
                        blocks.push({
                            selector: currentBlock.selector,
                            body
                        });
                    }
                }

                segmentStart = i + 1;
            }
        }

        const emptyRules = blocks.filter(
            block => block.body.trim().length === 0
        );

        emptyRules.forEach(block => {
            issues.push(
                `Порожнє CSS-правило: ${block.selector}`
            );
        });

        const selectorCounts = new Map<string, number>();

        for (const block of blocks) {
            const normalizedSelector = block.selector
                .replace(/\s+/g, ' ')
                .trim();

            selectorCounts.set(
                normalizedSelector,
                (selectorCounts.get(normalizedSelector) || 0) + 1
            );
        }

        const duplicateSelectors = Array.from(selectorCounts.entries())
            .filter(([, count]) => count > 1);

        duplicateSelectors.forEach(([selector, count]) => {
            issues.push(
                `Селектор "${selector}" повторюється ${count} рази.`
            );
        });

        const fixedCount = blocks.filter(
            block => /\bposition\s*:\s*fixed\b/i.test(block.body)
        ).length;

        if (fixedCount > 0) {
            issues.push(
                `Знайдено position: fixed у ${fixedCount} CSS-правилах. Перевір поведінку на мобільних екранах.`
            );
        }

        const outlineMatches = css.match(
            /\boutline\s*:\s*(?:none|0)\s*;/gi
        ) || [];

        if (outlineMatches.length > 0) {
            issues.push(
                `Знайдено outline: none або outline: 0: ${outlineMatches.length}. Переконайся, що для клавіатурної навігації є альтернативний індикатор фокусу.`
            );
        }

        return issues;
    }

    // ==========================================
    // ОЧИЩЕННЯ CSS-КОМЕНТАРІВ
    // ==========================================

    private removeCssComments(code: string): string {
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
                    result += char === '\n' ? '\n' : ' ';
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

                if (char === quote) {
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

    // ==========================================
    // ПОШУК ПОЗИЦІЙ ПОТЕНЦІЙНИХ РИЗИКІВ
    // ==========================================

    private addSecurityMatches(
        code: string,
        pattern: RegExp,
        severity: SecurityLevel,
        message: string,
        issues: SecurityIssue[]
    ): void {
        const regex = new RegExp(
            pattern.source,
            pattern.flags.includes('g')
                ? pattern.flags
                : pattern.flags + 'g'
        );

        let match: RegExpExecArray | null;

        while ((match = regex.exec(code)) !== null) {
            const line = code
                .slice(0, match.index)
                .split('\n').length;

            issues.push({
                line,
                severity,
                message
            });

            // Захист від нескінченного циклу для regex з нульовою довжиною.
            if (match[0].length === 0) {
                regex.lastIndex++;
            }
        }
    }

    // ==========================================
    // МАСКУВАННЯ КОМЕНТАРІВ І РЯДКІВ JAVASCRIPT
    // ==========================================

    private maskJavaScriptCommentsAndStrings(code: string): string {
        const chars = code.split('');

        let state:
            | 'code'
            | 'lineComment'
            | 'blockComment'
            | 'singleString'
            | 'doubleString'
            | 'templateString' = 'code';

        let escaped = false;

        for (let i = 0; i < code.length; i++) {
            const char = code[i];
            const next = code[i + 1];

            if (state === 'lineComment') {
                if (char === '\n') {
                    state = 'code';
                } else {
                    chars[i] = ' ';
                }
                continue;
            }

            if (state === 'blockComment') {
                if (char === '*' && next === '/') {
                    chars[i] = ' ';
                    chars[i + 1] = ' ';
                    i++;
                    state = 'code';
                } else if (char !== '\n') {
                    chars[i] = ' ';
                }
                continue;
            }

            if (
                state === 'singleString' ||
                state === 'doubleString' ||
                state === 'templateString'
            ) {
                if (char !== '\n') {
                    chars[i] = ' ';
                }

                if (escaped) {
                    escaped = false;
                    continue;
                }

                if (char === '\\') {
                    escaped = true;
                    continue;
                }

                if (
                    (state === 'singleString' && char === "'") ||
                    (state === 'doubleString' && char === '"') ||
                    (state === 'templateString' && char === '`')
                ) {
                    state = 'code';
                }

                continue;
            }

            if (char === '/' && next === '/') {
                chars[i] = ' ';
                chars[i + 1] = ' ';
                i++;
                state = 'lineComment';
                continue;
            }

            if (char === '/' && next === '*') {
                chars[i] = ' ';
                chars[i + 1] = ' ';
                i++;
                state = 'blockComment';
                continue;
            }

            if (char === "'") {
                chars[i] = ' ';
                state = 'singleString';
                escaped = false;
                continue;
            }

            if (char === '"') {
                chars[i] = ' ';
                state = 'doubleString';
                escaped = false;
                continue;
            }

            if (char === '`') {
                chars[i] = ' ';
                state = 'templateString';
                escaped = false;
            }
        }

        return chars.join('');
    }

    // ==========================================
    // МАСКУВАННЯ ЛИШЕ КОМЕНТАРІВ JAVASCRIPT
    // ==========================================

    private maskJavaScriptComments(code: string): string {
        const chars = code.split('');
        let state: 'code' | 'lineComment' | 'blockComment' | 'singleString' | 'doubleString' | 'templateString' = 'code';
        let escaped = false;

        for (let i = 0; i < code.length; i++) {
            const char = code[i];
            const next = code[i + 1];

            if (state === 'lineComment') {
                if (char === '\n') {
                    state = 'code';
                } else {
                    chars[i] = ' ';
                }
                continue;
            }

            if (state === 'blockComment') {
                if (char === '*' && next === '/') {
                    chars[i] = ' ';
                    chars[i + 1] = ' ';
                    i++;
                    state = 'code';
                } else if (char !== '\n' && char !== '\r') {
                    chars[i] = ' ';
                }
                continue;
            }

            if (state === 'singleString' || state === 'doubleString' || state === 'templateString') {
                if (escaped) {
                    escaped = false;
                    continue;
                }
                if (char === '\\') {
                    escaped = true;
                    continue;
                }
                if (
                    (state === 'singleString' && char === "'") ||
                    (state === 'doubleString' && char === '"') ||
                    (state === 'templateString' && char === '`')
                ) {
                    state = 'code';
                }
                continue;
            }

            if (char === '/' && next === '/') {
                chars[i] = ' ';
                chars[i + 1] = ' ';
                i++;
                state = 'lineComment';
                continue;
            }

            if (char === '/' && next === '*') {
                chars[i] = ' ';
                chars[i + 1] = ' ';
                i++;
                state = 'blockComment';
                continue;
            }

            if (char === "'") {
                state = 'singleString';
                escaped = false;
            } else if (char === '"') {
                state = 'doubleString';
                escaped = false;
            } else if (char === '`') {
                state = 'templateString';
                escaped = false;
            }
        }

        return chars.join('');
    }

    // Визначає саме другий аргумент postMessage, а не будь-яку зірочку
    // в іншому аргументі або вкладеному виклику.
    private findWildcardPostMessageCalls(code: string): number[] {
        const commentMaskedCode = this.maskJavaScriptComments(code);
        const callScanCode = this.maskJavaScriptCommentsAndStrings(commentMaskedCode);
        const callPattern = /\.\s*postMessage\s*\(/g;
        const positions: number[] = [];
        let callMatch: RegExpExecArray | null;

        while ((callMatch = callPattern.exec(callScanCode)) !== null) {
            const openParen = callPattern.lastIndex - 1;
            const argumentRanges: Array<{ start: number; end: number }> = [];
            let argumentStart = openParen + 1;
            let parenDepth = 0;
            let bracketDepth = 0;
            let braceDepth = 0;
            let quote: "'" | '"' | '`' | null = null;
            let escaped = false;
            let closed = false;

            for (let i = openParen + 1; i < commentMaskedCode.length; i++) {
                const char = commentMaskedCode[i];

                if (quote !== null) {
                    if (escaped) {
                        escaped = false;
                        continue;
                    }
                    if (char === '\\') {
                        escaped = true;
                        continue;
                    }
                    if (char === quote) {
                        quote = null;
                    }
                    continue;
                }

                if (char === "'" || char === '"' || char === '`') {
                    quote = char;
                    continue;
                }

                if (char === '(') {
                    parenDepth++;
                    continue;
                }
                if (char === ')') {
                    if (parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
                        argumentRanges.push({ start: argumentStart, end: i });
                        closed = true;
                        break;
                    }
                    parenDepth = Math.max(0, parenDepth - 1);
                    continue;
                }
                if (char === '[') {
                    bracketDepth++;
                    continue;
                }
                if (char === ']') {
                    bracketDepth = Math.max(0, bracketDepth - 1);
                    continue;
                }
                if (char === '{') {
                    braceDepth++;
                    continue;
                }
                if (char === '}') {
                    braceDepth = Math.max(0, braceDepth - 1);
                    continue;
                }
                if (char === ',' && parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
                    argumentRanges.push({ start: argumentStart, end: i });
                    argumentStart = i + 1;
                }
            }

            if (!closed || argumentRanges.length < 2) {
                continue;
            }

            const secondArgument = commentMaskedCode
                .slice(argumentRanges[1].start, argumentRanges[1].end)
                .trim();

            if (/^(?:'\*'|"\*")$/.test(secondArgument)) {
                positions.push(callMatch.index);
            }
        }

        return positions;
    }

    // ==========================================
    // БЕЗПЕКА JAVASCRIPT / TYPESCRIPT
    // ==========================================

    private analyzeJavaScriptSecurity(code: string): SecurityIssue[] {
        const issues: SecurityIssue[] = [];
        const scanCode = this.maskJavaScriptCommentsAndStrings(code);

        this.addSecurityMatches(
            scanCode,
            /\beval\s*\(/g,
            'high',
            'Небезпечна конструкція eval(). Виконання рядка як коду може призвести до інʼєкції JavaScript.',
            issues
        );

        this.addSecurityMatches(
            scanCode,
            /\bnew\s+Function\s*\(/g,
            'high',
            'Знайдено new Function(). Динамічне створення функцій може створювати ризик виконання стороннього коду.',
            issues
        );

        this.addSecurityMatches(
            scanCode,
            /\.\s*innerHTML\s*=/g,
            'high',
            'Знайдено присвоєння innerHTML. Якщо HTML містить недовірені дані, можливий XSS.',
            issues
        );

        this.addSecurityMatches(
            scanCode,
            /\.\s*outerHTML\s*=/g,
            'high',
            'Знайдено присвоєння outerHTML. Перевір, чи не вставляються недовірені HTML-дані.',
            issues
        );

        this.addSecurityMatches(
            scanCode,
            /\.\s*insertAdjacentHTML\s*\(/g,
            'high',
            'Знайдено insertAdjacentHTML(). Перевір, чи не передаються в нього недовірені дані.',
            issues
        );

        this.addSecurityMatches(
            scanCode,
            /\bdocument\s*\.\s*write\s*\(/g,
            'high',
            'Знайдено document.write(). Такий спосіб вставлення HTML може створювати ризики XSS.',
            issues
        );

        this.addSecurityMatches(
            scanCode,
            /\bdangerouslySetInnerHTML\b/g,
            'high',
            'Знайдено dangerouslySetInnerHTML. Переконайся, що HTML очищений і не містить небезпечного коду.',
            issues
        );

        for (const position of this.findWildcardPostMessageCalls(code)) {
            issues.push({
                line: code.slice(0, position).split('\n').length,
                severity: 'medium',
                message: 'Знайдено postMessage() із цільовим origin "*". Перевір, чи можна вказати конкретний origin.'
            });
        }

        this.addSecurityMatches(
            scanCode,
            /\blocalStorage\s*\.\s*setItem\s*\(/g,
            'medium',
            'Знайдено збереження даних у localStorage. Не зберігай там паролі, токени доступу або інші секрети.',
            issues
        );

        this.addSecurityMatches(
            scanCode,
            /\bsessionStorage\s*\.\s*setItem\s*\(/g,
            'medium',
            'Знайдено збереження даних у sessionStorage. Не зберігай там паролі або секретні токени.',
            issues
        );

        return issues.sort((a, b) => a.line - b.line);
    }

    // ==========================================
    // БЕЗПЕКА HTML
    // ==========================================

    private analyzeHtmlSecurity(code: string): SecurityIssue[] {
        const issues: SecurityIssue[] = [];

        const html = code.replace(
            /<!--[\s\S]*?-->/g,
            match => match.replace(/[^\n]/g, ' ')
        );

        this.addSecurityMatches(
            html,
            /\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi,
            'medium',
            'Знайдено вбудований обробник події HTML, наприклад onclick. Перевір можливість використання addEventListener().',
            issues
        );

        this.addSecurityMatches(
            html,
            /\b(?:href|src|action|formaction)\s*=\s*(?:"\s*javascript:|'\s*javascript:|javascript:)/gi,
            'high',
            'Знайдено URL зі схемою javascript:. Такі посилання можуть виконувати JavaScript.',
            issues
        );

        this.addSecurityMatches(
            html,
            /<script\b[^>]*\bsrc\s*=\s*["']http:\/\//gi,
            'medium',
            'Знайдено зовнішній скрипт через HTTP. Використовуй HTTPS.',
            issues
        );

        const scriptPattern = /<script\b[^>]*\bsrc\s*=\s*["']https?:\/\/[^"']+["'][^>]*>/gi;
        let scriptMatch: RegExpExecArray | null;

        while ((scriptMatch = scriptPattern.exec(html)) !== null) {
            if (!/\bintegrity\s*=/i.test(scriptMatch[0])) {
                issues.push({
                    line: html.slice(0, scriptMatch.index).split('\n').length,
                    severity: 'low',
                    message: 'Зовнішній скрипт не має атрибута integrity. Для ресурсів CDN розглянь Subresource Integrity.'
                });
            }
        }

        const iframePattern = /<iframe\b[^>]*>/gi;
        let iframeMatch: RegExpExecArray | null;

        while ((iframeMatch = iframePattern.exec(html)) !== null) {
            if (!/\bsandbox(?:\s|=|>)/i.test(iframeMatch[0])) {
                issues.push({
                    line: html.slice(0, iframeMatch.index).split('\n').length,
                    severity: 'medium',
                    message: 'Знайдено iframe без sandbox. Перевір, чи потрібне обмеження можливостей вбудованого документа.'
                });
            }
        }

        const blankLinkPattern = /<a\b[^>]*\btarget\s*=\s*["']_blank["'][^>]*>/gi;
        let blankLinkMatch: RegExpExecArray | null;

        while ((blankLinkMatch = blankLinkPattern.exec(html)) !== null) {
            const relMatch = blankLinkMatch[0].match(
                /\brel\s*=\s*["']([^"']*)["']/i
            );

            const relValues = relMatch
                ? relMatch[1].toLowerCase().split(/\s+/)
                : [];

            if (!relValues.includes('noopener') && !relValues.includes('noreferrer')) {
                issues.push({
                    line: html.slice(0, blankLinkMatch.index).split('\n').length,
                    severity: 'medium',
                    message: 'Знайдено посилання target="_blank" без rel="noopener" або rel="noreferrer".'
                });
            }
        }

        return issues.sort((a, b) => a.line - b.line);
    }

    // ==========================================
    // ПЕРЕВІРКА БЕЗПЕКИ
    // ==========================================

    private async analyzeSecurity(webview: vscode.Webview): Promise<void> {
        const editor = vscode.window.activeTextEditor;

        if (!editor) {
            webview.postMessage({
                command: 'analysisResult',
                text: 'Помилка: спочатку відкрий HTML, JavaScript або TypeScript файл.'
            });
            return;
        }

        const document = editor.document;
        const code = document.getText();

        const jsLanguages = [
            'javascript',
            'javascriptreact',
            'typescript',
            'typescriptreact'
        ];

        let issues: SecurityIssue[] = [];

        if (document.languageId === 'html') {
            issues = this.analyzeHtmlSecurity(code);
        } else if (jsLanguages.includes(document.languageId)) {
            issues = this.analyzeJavaScriptSecurity(code);
        } else {
            webview.postMessage({
                command: 'analysisResult',
                text: [
                    'ПЕРЕВІРКА БЕЗПЕКИ',
                    '==============================',
                    `Файл: ${path.basename(document.fileName)}`,
                    `Мова: ${document.languageId}`,
                    '',
                    'Перевірка підтримує HTML, JavaScript і TypeScript.',
                    'Для цього типу файлу перевірку не виконано.'
                ].join('\n')
            });
            return;
        }

        this.securityDocumentUri = document.uri;

        const highCount = issues.filter(
            issue => issue.severity === 'high'
        ).length;

        const mediumCount = issues.filter(
            issue => issue.severity === 'medium'
        ).length;

        const lowCount = issues.filter(
            issue => issue.severity === 'low'
        ).length;

        webview.postMessage({
            command: 'securityResult',
            fileName: path.basename(document.fileName),
            language: document.languageId,
            lineCount: document.lineCount,
            issues,
            totals: {
                high: highCount,
                medium: mediumCount,
                low: lowCount,
                total: issues.length
            }
        });
    }

    // ==========================================
    // ПЕРЕХІД ДО ПРОБЛЕМНОГО РЯДКА
    // ==========================================

    private async goToSecurityLine(line: number): Promise<void> {
        if (!this.securityDocumentUri) {
            vscode.window.showWarningMessage(
                'Спочатку виконай перевірку безпеки.'
            );
            return;
        }

        if (!Number.isInteger(line) || line < 1) {
            return;
        }

        try {
            const document = await vscode.workspace.openTextDocument(
                this.securityDocumentUri
            );

            const editor = await vscode.window.showTextDocument(document);

            const targetLine = Math.min(
                line - 1,
                document.lineCount - 1
            );

            const position = new vscode.Position(targetLine, 0);

            editor.selection = new vscode.Selection(
                position,
                position
            );

            editor.revealRange(
                new vscode.Range(position, position),
                vscode.TextEditorRevealType.InCenter
            );

        } catch (error) {
            const message = error instanceof Error
                ? error.message
                : String(error);

            vscode.window.showErrorMessage(
                `Не вдалося перейти до рядка: ${message}`
            );
        }
    }

    // ==========================================
    // АНАЛІЗ ПРОЄКТУ
    // ==========================================

    private async analyzeProject(
        webview: vscode.Webview
    ): Promise<void> {
        const workspaceFolders = vscode.workspace.workspaceFolders;

        if (!workspaceFolders || workspaceFolders.length === 0) {
            webview.postMessage({
                command: 'analysisResult',
                text: 'Помилка: спочатку відкрий папку проєкту у VS Code.'
            });
            return;
        }

        try {
            const files = await vscode.workspace.findFiles(
                '**/*',
                '**/{node_modules,.git,dist,build,out}/**',
                10000
            );

            const extensions: Record<string, number> = {};

            for (const file of files) {
                const fileName = path.basename(file.fsPath);

                const extension = path.extname(fileName)
                    .slice(1)
                    .toLowerCase() ||
                    (
                        fileName.startsWith('.') &&
                            fileName.indexOf('.', 1) === -1
                            ? fileName.slice(1).toLowerCase()
                            : 'без розширення'
                    );

                extensions[extension] = (extensions[extension] || 0) + 1;
            }

            const sortedExtensions = Object.entries(extensions)
                .sort((a, b) => b[1] - a[1]);

            const extensionReport = sortedExtensions
                .map(([extension, count]) => {
                    const label = extension === 'без розширення'
                        ? extension
                        : `.${extension}`;

                    return `  ${label}: ${count}`;
                })
                .join('\n');

            const report = [
                'АНАЛІЗ ПРОЄКТУ',
                '==============================',
                `Назва: ${workspaceFolders[0].name}`,
                `Кількість кореневих папок: ${workspaceFolders.length}`,
                `Знайдено файлів: ${files.length}`,
                '',
                'ФАЙЛИ ЗА РОЗШИРЕННЯМИ',
                '==============================',
                extensionReport || 'Файлів не знайдено.',
                '',
                'Аналіз завершено.'
            ].join('\n');

            webview.postMessage({
                command: 'analysisResult',
                text: report
            });

        } catch (error) {
            const errorMessage = error instanceof Error
                ? error.message
                : String(error);

            webview.postMessage({
                command: 'analysisResult',
                text: `Помилка аналізу: ${errorMessage}`
            });
        }
    }

    // ==========================================
    // ІНТЕРФЕЙС БІЧНОЇ ПАНЕЛІ
    // ==========================================

    private getNonce(): string {
        const possible = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
        let nonce = '';

        for (let i = 0; i < 32; i++) {
            nonce += possible.charAt(Math.floor(Math.random() * possible.length));
        }

        return nonce;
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
        body {
            padding: 16px;
            color: var(--vscode-foreground);
            font-family: var(--vscode-font-family);
        }

        h2 {
            font-size: 18px;
            margin-bottom: 8px;
        }

        p {
            color: var(--vscode-descriptionForeground);
            line-height: 1.5;
        }

        button {
            width: 100%;
            padding: 9px;
            margin-top: 10px;
            border: none;
            border-radius: 4px;
            background: var(--vscode-button-background);
            color: var(--vscode-button-foreground);
            cursor: pointer;
        }

        button:hover {
            background: var(--vscode-button-hoverBackground);
        }

        .section {
            margin-top: 24px;
            padding-top: 12px;
            border-top: 1px solid var(--vscode-panel-border);
        }

        #result {
            margin-top: 20px;
            padding: 10px;
            background: var(--vscode-textBlockQuote-background);
            border-left: 3px solid var(--vscode-focusBorder);
            white-space: pre-wrap;
            overflow-wrap: anywhere;
            font-size: 12px;
            line-height: 1.6;
        }

        .security-summary {
            margin: 12px 0;
            line-height: 1.8;
        }

        .security-item {
            display: block;
            width: 100%;
            padding: 10px;
            margin: 8px 0;
            text-align: left;
            white-space: normal;
            overflow-wrap: anywhere;
            background: var(--vscode-editor-background);
            border: 1px solid var(--vscode-panel-border);
            border-left: 4px solid var(--vscode-panel-border);
            color: var(--vscode-foreground);
        }

        .security-item:hover {
            background: var(--vscode-list-hoverBackground);
        }

        .security-item.high {
            border-left-color: var(--vscode-errorForeground);
        }

        .security-item.medium {
            border-left-color: var(--vscode-editorWarning-foreground);
        }

        .security-item.low {
            border-left-color: var(--vscode-textLink-foreground);
        }

        .security-level {
            display: block;
            font-weight: bold;
            margin-bottom: 5px;
        }

        .security-description {
            display: block;
            font-weight: normal;
        }

        .security-note {
            margin-top: 16px;
            color: var(--vscode-descriptionForeground);
            font-size: 11px;
        }
    </style>
</head>

<body>
    <h2>Viktor Dev Assistant</h2>

    <p>Твій локальний помічник для розробки.</p>

    <div class="section">
        <strong>Інструменти</strong>

        <button id="analyzeProjectButton" type="button">
            Аналіз проєкту
        </button>

        <button id="analyzeCodeButton" type="button">
            Аналіз коду
        </button>

        <button id="analyzeSecurityButton" type="button">
            Перевірка безпеки
        </button>

        <button id="seoButton" type="button">
            SEO-аналіз
        </button>
    </div>

    <div id="result" hidden></div>

    <script nonce="${nonce}">
        const vscode = acquireVsCodeApi();

        document.getElementById('analyzeProjectButton').addEventListener('click', analyzeProject);
        document.getElementById('analyzeCodeButton').addEventListener('click', analyzeCode);
        document.getElementById('analyzeSecurityButton').addEventListener('click', analyzeSecurity);
        document.getElementById('seoButton').addEventListener('click', () => showMessage('SEO-аналіз'));

        function analyzeProject() {
            showLoading('Аналізуємо проєкт...');

            vscode.postMessage({
                command: 'analyzeProject'
            });
        }

        function analyzeCode() {
            showLoading('Аналізуємо код...');

            vscode.postMessage({
                command: 'analyzeCode'
            });
        }

        function analyzeSecurity() {
            showLoading('Перевіряємо безпеку...');

            vscode.postMessage({
                command: 'analyzeSecurity'
            });
        }

        function showLoading(text) {
            const result = document.getElementById('result');

            result.hidden = false;
            result.replaceChildren();
            result.textContent = text;
        }

        function showMessage(action) {
            vscode.postMessage({
                command: 'showMessage',
                action: action
            });
        }

        function renderSecurityResult(message) {
            const result = document.getElementById('result');

            result.hidden = false;
            result.replaceChildren();

            const heading = document.createElement('strong');
            heading.textContent = 'ПЕРЕВІРКА БЕЗПЕКИ';
            result.appendChild(heading);

            const details = document.createElement('p');
            details.textContent =
                'Файл: ' + message.fileName +
                '\\nМова: ' + message.language +
                '\\nКількість рядків: ' + message.lineCount;

            result.appendChild(details);

            const summary = document.createElement('div');
            summary.className = 'security-summary';

            summary.textContent =
                'ЗАГАЛЬНИЙ РЕЗУЛЬТАТ\\n' +
                '==============================\\n' +
                'Високий ризик: ' + message.totals.high + '\\n' +
                'Середній ризик: ' + message.totals.medium + '\\n' +
                'Низький ризик: ' + message.totals.low + '\\n' +
                'Усього: ' + message.totals.total;

            result.appendChild(summary);

            const separator = document.createElement('p');
            separator.textContent = 'ЗНАЙДЕНІ ПОТЕНЦІЙНІ РИЗИКИ';
            result.appendChild(separator);

            if (message.issues.length === 0) {
                const clean = document.createElement('p');
                clean.textContent =
                    'За перевіреними правилами потенційних ризиків не знайдено.';
                result.appendChild(clean);
            }

            const labels = {
                high: 'ВИСОКИЙ РИЗИК',
                medium: 'СЕРЕДНІЙ РИЗИК',
                low: 'НИЗЬКИЙ РИЗИК'
            };

            message.issues.forEach((issue, index) => {
                const button = document.createElement('button');

                button.className =
                    'security-item ' + issue.severity;

                const level = document.createElement('span');
                level.className = 'security-level';
                level.textContent =
                    (index + 1) + '. ' + labels[issue.severity];

                const description = document.createElement('span');
                description.className = 'security-description';
                description.textContent =
                    'Рядок ' + issue.line + ': ' + issue.message;

                button.appendChild(level);
                button.appendChild(description);

                button.addEventListener('click', () => {
                    vscode.postMessage({
                        command: 'goToSecurityLine',
                        line: issue.line
                    });
                });

                result.appendChild(button);
            });

            const note = document.createElement('p');
            note.className = 'security-note';
            note.textContent =
                'Натисни на зауваження, щоб перейти до відповідного рядка. ' +
                'Це статична евристична перевірка, а не повний аудит безпеки. ' +
                'Можливі хибні спрацювання.';

            result.appendChild(note);
        }

        window.addEventListener('message', event => {
            const message = event.data;

            if (message.command === 'analysisResult') {
                const result = document.getElementById('result');

                result.hidden = false;
                result.replaceChildren();
                result.textContent = message.text;
            }

            if (message.command === 'securityResult') {
                renderSecurityResult(message);
            }
        });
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

    const provider = new ViktorAssistantProvider();

    context.subscriptions.push(
        vscode.window.registerWebviewViewProvider(
            ViktorAssistantProvider.viewType,
            provider
        )
    );
}

export function deactivate(): void { }