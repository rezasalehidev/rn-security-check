import * as ts from 'typescript';
import { getNodeLocation, walkAst } from '../astUtils.js';
import type { SecurityFinding, SourceRuleContext } from '../types.js';

const HTTP_URL_WITH_HOST_PATTERN = /^http:\/\/[a-z0-9.-]+/i;
const ALLOWED_HTTP_HOST_PATTERN =
  /^http:\/\/(localhost|127\.0\.0\.1|10\.0\.2\.2|0\.0\.0\.0|\[::1\]|schemas\.android\.com|www\.w3\.org|ns\.adobe\.com|example\.com)(:|\/|$)/i;

const SECRET_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'Private Key',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
  },
  { label: 'AWS Access Key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Stripe Live Key', regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/ },
  { label: 'GitHub Token', regex: /\b(?:ghp|gho|ghu|ghs)_[0-9a-zA-Z]{30,}\b/ },
  { label: 'OpenAI API Key', regex: /\bsk-(?:proj-)?[0-9a-zA-Z_-]{24,}\b/ },
  { label: 'Slack Token', regex: /\bxox[baprs]-[0-9a-zA-Z-]{12,}\b/ },
  { label: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
];

const CLIENT_PUBLIC_ENV_PATTERN =
  /\b(?:EXPO_PUBLIC|NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|DATABASE_URL|ADMIN_KEY|MASTER_KEY)[A-Z0-9_]*\b/;

function maskSecretValue(snippet: string): string {
  return snippet.replace(
    /(['"`])([^'"`]{8,})\1/g,
    (_m, quote: string, val: string) =>
      `${quote}${val.slice(0, 6)}***${val.slice(-2)}${quote}`
  );
}

function checkStringLiteral(
  node: ts.StringLiteral | ts.NoSubstitutionTemplateLiteral,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const text = node.text;

  if (
    HTTP_URL_WITH_HOST_PATTERN.test(text) &&
    !ALLOWED_HTTP_HOST_PATTERN.test(text)
  ) {
    const loc = getNodeLocation(ctx.sourceFile, node, lines);
    findings.push({
      ruleId: 'NET001',
      title: 'Cleartext HTTP Endpoint',
      severity: 'medium',
      category: 'network',
      filePath: ctx.file.relativePath,
      line: loc.line,
      column: loc.column,
      snippet: loc.snippet,
      message: `Cleartext HTTP URL "${text}" transmits traffic without TLS encryption.`,
      recommendation:
        'Upgrade the endpoint to https:// (keep http:// only for local development hosts).',
      fixExample: `const API_URL = '${text.replace(/^http:\/\//i, 'https://')}';`,
    });
  }

  for (const pattern of SECRET_PATTERNS) {
    if (pattern.regex.test(text)) {
      const loc = getNodeLocation(ctx.sourceFile, node, lines);
      findings.push({
        ruleId: 'SEC001',
        title: 'Hardcoded Secret or Private Key',
        severity: 'critical',
        category: 'secrets',
        filePath: ctx.file.relativePath,
        line: loc.line,
        column: loc.column,
        snippet: maskSecretValue(loc.snippet),
        message: `Detected hardcoded ${pattern.label} in client-accessible source code.`,
        recommendation:
          'Revoke and rotate this key immediately. Move secrets to a backend proxy or server-only environment variable.',
        fixExample: `// Call your backend API instead of embedding ${pattern.label} in mobile/web bundles`,
      });
      break;
    }
  }

  return findings;
}

/** Runs AST checks for cleartext HTTP URLs, hardcoded secrets, and public secret env vars. */
export function runNetworkAndSecretRules(
  ctx: SourceRuleContext
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = ctx.content.split(/\r?\n/);

  walkAst(ctx.sourceFile, (node) => {
    if (
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node)
    ) {
      findings.push(...checkStringLiteral(node, ctx, lines));
      return;
    }

    if (ts.isPropertyAccessExpression(node)) {
      const name = node.name.text;
      if (CLIENT_PUBLIC_ENV_PATTERN.test(name)) {
        const loc = getNodeLocation(ctx.sourceFile, node, lines);
        findings.push({
          ruleId: 'SEC002',
          title: 'Sensitive Client-Exposed Environment Variable',
          severity: 'high',
          category: 'secrets',
          filePath: ctx.file.relativePath,
          line: loc.line,
          column: loc.column,
          snippet: loc.snippet,
          message: `Environment variable "${name}" uses a public client prefix and exposes a secret-named value in the bundle.`,
          recommendation:
            'Remove the public prefix and read sensitive credentials only on your backend server.',
          fixExample: `// Server-only env (no EXPO_PUBLIC_ / NEXT_PUBLIC_ / VITE_ / REACT_APP_ prefix)\nconst key = process.env.API_SECRET;`,
        });
      }
    }
  });

  return findings;
}
