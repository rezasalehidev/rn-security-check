import * as ts from 'typescript';
import { getNodeLocation, getStaticStringValue, walkAst } from '../astUtils.js';
import type { SecurityFinding, SourceRuleContext } from '../types.js';

const SENSITIVE_KEY_PATTERN =
  /(token|auth|jwt|session|password|passwd|secret|pin|api[_-]?key|private[_-]?key|refresh|credential)/i;

const CONSOLE_METHODS = new Set(['log', 'debug', 'info', 'warn', 'error']);

function hasEncryptedMmkvSetup(content: string): boolean {
  return /new\s+MMKV\s*\(\s*\{[^}]*encryptionKey\s*:/s.test(content);
}

function isGuardedByDevCheck(node: ts.Node): boolean {
  let current: ts.Node | undefined = node.parent;
  while (current) {
    if (ts.isIfStatement(current)) {
      const condText = current.expression.getText();
      if (/\b__DEV__\b/.test(condText) || /NODE_ENV\s*!==?\s*['"]production['"]/.test(condText)) {
        return true;
      }
    }
    current = current.parent;
  }
  return false;
}

function extractSensitiveIdentifier(arg: ts.Node): string | null {
  let found: string | null = null;
  walkAst(arg, (child) => {
    if (found) {
      return;
    }
    if (ts.isIdentifier(child) && SENSITIVE_KEY_PATTERN.test(child.text)) {
      found = child.text;
    }
  });
  return found;
}

function checkStorageCall(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[],
  hasEncryptedMmkv: boolean
): SecurityFinding | null {
  if (!ts.isPropertyAccessExpression(node.expression)) {
    return null;
  }

  const methodName = node.expression.name.text;
  const receiverText = node.expression.expression.getText(ctx.sourceFile);

  const isAsyncStorageWrite =
    /AsyncStorage$/i.test(receiverText) &&
    (methodName === 'setItem' || methodName === 'mergeItem');
  const isUnencryptedMmkvWrite =
    !hasEncryptedMmkv &&
    /mmkv|storage/i.test(receiverText) &&
    methodName === 'set';

  if (!isAsyncStorageWrite && !isUnencryptedMmkvWrite) {
    return null;
  }

  const keyArg = node.arguments[0];
  const staticKey = getStaticStringValue(keyArg);
  const keyText = staticKey ?? keyArg?.getText(ctx.sourceFile) ?? '';
  if (!SENSITIVE_KEY_PATTERN.test(keyText)) {
    return null;
  }

  const loc = getNodeLocation(ctx.sourceFile, node, lines);
  return {
    ruleId: 'RN001',
    title: 'Insecure Token or Secret Storage',
    severity: 'high',
    category: 'storage',
    filePath: ctx.file.relativePath,
    line: loc.line,
    column: loc.column,
    snippet: loc.snippet,
    message: `Storing "${keyText}" in ${isAsyncStorageWrite ? 'AsyncStorage' : 'unencrypted MMKV'} leaves sensitive data unencrypted on device storage.`,
    recommendation:
      'Use expo-secure-store, react-native-keychain, or MMKV configured with a hardware-stored encryptionKey.',
    fixExample: `import * as SecureStore from 'expo-secure-store';\nawait SecureStore.setItemAsync(${JSON.stringify(staticKey ?? 'auth_token')}, value);`,
  };
}

function checkConsoleCall(
  node: ts.CallExpression,
  ctx: SourceRuleContext,
  lines: readonly string[]
): SecurityFinding | null {
  if (!ts.isPropertyAccessExpression(node.expression)) {
    return null;
  }
  const receiver = node.expression.expression;
  const method = node.expression.name.text;
  if (
    !ts.isIdentifier(receiver) ||
    receiver.text !== 'console' ||
    !CONSOLE_METHODS.has(method)
  ) {
    return null;
  }

  if (isGuardedByDevCheck(node)) {
    return null;
  }

  for (const arg of node.arguments) {
    const sensitiveName = extractSensitiveIdentifier(arg);
    if (!sensitiveName) {
      continue;
    }

    const loc = getNodeLocation(ctx.sourceFile, node, lines);
    return {
      ruleId: 'RN002',
      title: 'Sensitive Data Logged to Console',
      severity: 'medium',
      category: 'logging',
      filePath: ctx.file.relativePath,
      line: loc.line,
      column: loc.column,
      snippet: loc.snippet,
      message: `console.${method}() references sensitive identifier "${sensitiveName}" without a __DEV__ guard.`,
      recommendation:
        'Remove sensitive console logs or wrap diagnostic logging inside `if (__DEV__) { ... }` and redact secret values.',
      fixExample: `if (__DEV__) {\n  console.log('Auth state updated'); // Never log raw tokens/passwords\n}`,
    };
  }

  return null;
}

/** Runs AST checks for insecure mobile storage and sensitive console logging. */
export function runStorageAndLoggingRules(
  ctx: SourceRuleContext
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = ctx.content.split(/\r?\n/);
  const encryptedMmkv = hasEncryptedMmkvSetup(ctx.content);

  walkAst(ctx.sourceFile, (node) => {
    if (!ts.isCallExpression(node)) {
      return;
    }

    const storageFinding = checkStorageCall(node, ctx, lines, encryptedMmkv);
    if (storageFinding) {
      findings.push(storageFinding);
    }

    const consoleFinding = checkConsoleCall(node, ctx, lines);
    if (consoleFinding) {
      findings.push(consoleFinding);
    }
  });

  return findings;
}
