import * as ts from 'typescript';
import {
  getJsxAttribute,
  getJsxAttributeExpression,
  getNodeLocation,
  getStaticStringValue,
  walkAst,
} from '../astUtils.js';
import type { SecurityFinding, SourceRuleContext } from '../types.js';

const DANGEROUS_WEBVIEW_BOOL_PROPS = [
  'allowFileAccess',
  'allowUniversalAccessFromFileURLs',
  'allowFileAccessFromFileURLs',
] as const;

function hasBooleanPropEnabled(
  attrs: ts.JsxAttributes,
  propName: string
): boolean {
  const attr = getJsxAttribute(attrs, propName);
  if (!attr) {
    return false;
  }
  if (!attr.initializer) {
    return true;
  }
  const expr = getJsxAttributeExpression(attr);
  return expr?.kind === ts.SyntaxKind.TrueKeyword;
}

function hasWildcardOriginWhitelist(attrs: ts.JsxAttributes): boolean {
  const attr = getJsxAttribute(attrs, 'originWhitelist');
  const expr = getJsxAttributeExpression(attr);
  if (!expr || !ts.isArrayLiteralExpression(expr)) {
    return false;
  }
  return expr.elements.some((el) => getStaticStringValue(el) === '*');
}

function checkWebViewElement(
  tagName: string,
  attrs: ts.JsxAttributes,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  if (tagName !== 'WebView') {
    return null;
  }

  const issues: string[] = [];
  if (hasWildcardOriginWhitelist(attrs)) {
    issues.push("originWhitelist={['*']}");
  }
  for (const prop of DANGEROUS_WEBVIEW_BOOL_PROPS) {
    if (hasBooleanPropEnabled(attrs, prop)) {
      issues.push(`${prop}={true}`);
    }
  }
  const mixedExpr = getJsxAttributeExpression(
    getJsxAttribute(attrs, 'mixedContentMode')
  );
  if (getStaticStringValue(mixedExpr) === 'always') {
    issues.push('mixedContentMode="always"');
  }

  if (issues.length === 0) {
    return null;
  }

  const loc = getNodeLocation(ctx.sourceFile, attrs, lines);
  return {
    ruleId: 'RN003',
    title: 'Insecure WebView Configuration',
    severity: 'high',
    category: 'webview',
    filePath: ctx.file.relativePath,
    line: loc.line,
    column: loc.column,
    snippet: loc.snippet,
    message: `WebView enables permissive security settings: ${issues.join(', ')}.`,
    recommendation:
      'Restrict originWhitelist to trusted https:// domains, disable file access flags, and avoid mixedContentMode="always".',
    fixExample: `<WebView\n  originWhitelist={['https://app.example.com']}\n  allowFileAccess={false}\n  mixedContentMode="never"\n/>`,
  };
}

function checkAnchorTabnabbing(
  tagName: string,
  attrs: ts.JsxAttributes,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  if (tagName !== 'a') {
    return null;
  }

  const targetAttr = getJsxAttribute(attrs, 'target');
  const targetVal = getStaticStringValue(getJsxAttributeExpression(targetAttr));
  if (targetVal !== '_blank') {
    return null;
  }

  const relAttr = getJsxAttribute(attrs, 'rel');
  const relVal = getStaticStringValue(getJsxAttributeExpression(relAttr)) ?? '';
  const hasNoopener = /\bnoopener\b/i.test(relVal);
  const hasNoreferrer = /\bnoreferrer\b/i.test(relVal);

  if (hasNoopener && hasNoreferrer) {
    return null;
  }

  const loc = getNodeLocation(ctx.sourceFile, attrs, lines);
  return {
    ruleId: 'REACT003',
    title: 'External Link Missing rel="noopener noreferrer"',
    severity: 'medium',
    category: 'xss',
    filePath: ctx.file.relativePath,
    line: loc.line,
    column: loc.column,
    snippet: loc.snippet,
    message: 'Anchor with target="_blank" is missing rel="noopener noreferrer".',
    recommendation:
      'Add rel="noopener noreferrer" to prevent window.opener reverse tabnabbing.',
    fixExample: `<a href={url} target="_blank" rel="noopener noreferrer">Open</a>`,
    autoFix: {
      description: 'Add rel="noopener noreferrer" to target="_blank" anchor',
      apply: (content: string) =>
        content.replace(
          /(<a\b[^>]*\btarget\s*=\s*["']_blank["'])(?![^>]*\brel\s*=)/gi,
          '$1 rel="noopener noreferrer"'
        ),
    },
  };
}

function checkDangerouslySetInnerHtml(
  attrs: ts.JsxAttributes,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  const attr = getJsxAttribute(attrs, 'dangerouslySetInnerHTML');
  if (!attr) {
    return null;
  }

  const exprText = attr.getText(ctx.sourceFile);
  if (/DOMPurify\.sanitize|sanitizeHtml|sanitize\s*\(/i.test(exprText)) {
    return null;
  }

  const loc = getNodeLocation(ctx.sourceFile, attr, lines);
  return {
    ruleId: 'REACT001',
    title: 'Unsanitized dangerouslySetInnerHTML',
    severity: 'high',
    category: 'xss',
    filePath: ctx.file.relativePath,
    line: loc.line,
    column: loc.column,
    snippet: loc.snippet,
    message:
      'dangerouslySetInnerHTML injects raw HTML without an inline DOMPurify / sanitize call.',
    recommendation:
      'Sanitize untrusted HTML with DOMPurify.sanitize() before rendering, or render structured React elements.',
    fixExample: `import DOMPurify from 'dompurify';\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />`,
  };
}

function hasUrlSchemeValidation(content: string): boolean {
  return /startsWith\s*\(\s*['"]https:\/\/['"]\s*\)|new\s+URL\s*\(|ALLOWED_PROTOCOLS|canOpenURL/i.test(
    content
  );
}

function checkCallExpression(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  const calleeText = node.expression.getText(ctx.sourceFile);

  if (calleeText === 'eval') {
    const loc = getNodeLocation(ctx.sourceFile, node, lines);
    return {
      ruleId: 'REACT002',
      title: 'Dynamic Code Execution (eval / new Function)',
      severity: 'critical',
      category: 'xss',
      filePath: ctx.file.relativePath,
      line: loc.line,
      column: loc.column,
      snippet: loc.snippet,
      message: 'eval() executes arbitrary strings as JavaScript code.',
      recommendation:
        'Replace eval() with JSON.parse(), safe lookup maps, or structured expressions.',
      fixExample: `const parsed = JSON.parse(rawPayload);`,
    };
  }

  if (calleeText === 'document.write' || calleeText === 'document.writeln') {
    const loc = getNodeLocation(ctx.sourceFile, node, lines);
    return {
      ruleId: 'REACT004',
      title: 'Direct DOM HTML Sink Assignment',
      severity: 'high',
      category: 'xss',
      filePath: ctx.file.relativePath,
      line: loc.line,
      column: loc.column,
      snippet: loc.snippet,
      message: `${calleeText}() writes raw HTML directly to the DOM.`,
      recommendation:
        'Use React declarative rendering or textContent instead of document.write().',
      fixExample: `return <div>{safeText}</div>;`,
    };
  }

  if (calleeText === 'Linking.openURL') {
    const firstArg = node.arguments[0];
    if (getStaticStringValue(firstArg) !== null || hasUrlSchemeValidation(ctx.content)) {
      return null;
    }

    const loc = getNodeLocation(ctx.sourceFile, node, lines);
    return {
      ruleId: 'RN004',
      title: 'Unvalidated Linking.openURL Call',
      severity: 'high',
      category: 'network',
      filePath: ctx.file.relativePath,
      line: loc.line,
      column: loc.column,
      snippet: loc.snippet,
      message:
        'Linking.openURL() is called with a dynamic URL without scheme allowlist validation.',
      recommendation:
        'Validate that the URL starts with https:// (or an explicit allowlisted scheme) before calling Linking.openURL().',
      fixExample: `if (url.startsWith('https://')) {\n  await Linking.openURL(url);\n}`,
    };
  }

  return null;
}

/** Runs AST checks for WebView, Linking, XSS sinks, eval, and external link safety. */
export function runWebAndLinkRules(
  ctx: SourceRuleContext
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = ctx.content.split(/\r?\n/);

  walkAst(ctx.sourceFile, (node) => {
    if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
      const tagName = node.tagName.getText(ctx.sourceFile);
      const webViewFinding = checkWebViewElement(
        tagName,
        node.attributes,
        ctx,
        lines
      );
      if (webViewFinding) {
        findings.push(webViewFinding);
      }

      const anchorFinding = checkAnchorTabnabbing(
        tagName,
        node.attributes,
        ctx,
        lines
      );
      if (anchorFinding) {
        findings.push(anchorFinding);
      }

      const htmlFinding = checkDangerouslySetInnerHtml(
        node.attributes,
        ctx,
        lines
      );
      if (htmlFinding) {
        findings.push(htmlFinding);
      }
      return;
    }

    if (ts.isCallExpression(node)) {
      const callFinding = checkCallExpression(node, ctx, lines);
      if (callFinding) {
        findings.push(callFinding);
      }
      return;
    }

    if (
      ts.isNewExpression(node) &&
      node.expression.getText(ctx.sourceFile) === 'Function'
    ) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      findings.push({
        ruleId: 'REACT002',
        title: 'Dynamic Code Execution (eval / new Function)',
        severity: 'critical',
        category: 'xss',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message: 'new Function() compiles and executes arbitrary code strings.',
        recommendation: 'Avoid dynamic function compilation in client bundles.',
        fixExample: `// Use static functions or a safe lookup map instead of new Function()`,
      });
      return;
    }

    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isPropertyAccessExpression(node.left) &&
      (node.left.name.text === 'innerHTML' || node.left.name.text === 'outerHTML')
    ) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      findings.push({
        ruleId: 'REACT004',
        title: 'Direct DOM HTML Sink Assignment',
        severity: 'high',
        category: 'xss',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: loc.snippet,
        message: `Direct assignment to .${node.left.name.text} risks DOM XSS.`,
        recommendation: 'Use .textContent or sanitized React JSX rendering.',
        fixExample: `element.textContent = userInput;`,
      });
    }
  });

  return findings;
}
