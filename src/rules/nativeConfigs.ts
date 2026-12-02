import type { ScannedFile, SecurityFinding } from '../types.js';

const SENSITIVE_EXTRA_KEY_PATTERN =
  /(secret|private|password|passwd|api[_-]?key|service[_-]?role|token)/i;

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content[i] === '\n') {
      line++;
    }
  }
  return line;
}

function getLineSnippet(content: string, line: number): string {
  const lines = content.split(/\r?\n/);
  return (lines[line - 1] ?? '').trim();
}

/** Scans AndroidManifest.xml for cleartext traffic, backup, debuggable, and exported risks. */
export function scanAndroidManifest(
  file: ScannedFile,
  content: string
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  const cleartextMatch = /android:usesCleartextTraffic\s*=\s*["']true["']/i.exec(
    content
  );
  if (cleartextMatch) {
    const line = findLineNumber(content, cleartextMatch.index);
    findings.push({
      ruleId: 'ANDROID001',
      title: 'Android Cleartext Traffic Allowed',
      severity: 'high',
      category: 'native-config',
      filePath: file.relativePath,
      line,
      column: 1,
      snippet: getLineSnippet(content, line),
      message:
        'android:usesCleartextTraffic="true" permits unencrypted HTTP connections across the Android app.',
      recommendation:
        'Set android:usesCleartextTraffic="false" and use HTTPS (or a debug-only network_security_config.xml).',
      fixExample: `android:usesCleartextTraffic="false"`,
      autoFix: {
        description: 'Set android:usesCleartextTraffic="false"',
        apply: (text) =>
          text.replace(
            /android:usesCleartextTraffic\s*=\s*["']true["']/gi,
            'android:usesCleartextTraffic="false"'
          ),
      },
    });
  }

  const backupMatch = /android:allowBackup\s*=\s*["']true["']/i.exec(content);
  if (backupMatch) {
    const line = findLineNumber(content, backupMatch.index);
    findings.push({
      ruleId: 'ANDROID002',
      title: 'Android Auto-Backup Enabled',
      severity: 'medium',
      category: 'native-config',
      filePath: file.relativePath,
      line,
      column: 1,
      snippet: getLineSnippet(content, line),
      message:
        'android:allowBackup="true" allows app data backup extraction via ADB or cloud backups.',
      recommendation: 'Set android:allowBackup="false" in <application>.',
      fixExample: `android:allowBackup="false"`,
      autoFix: {
        description: 'Set android:allowBackup="false"',
        apply: (text) =>
          text.replace(
            /android:allowBackup\s*=\s*["']true["']/gi,
            'android:allowBackup="false"'
          ),
      },
    });
  }

  const debuggableMatch = /android:debuggable\s*=\s*["']true["']/i.exec(content);
  if (debuggableMatch) {
    const line = findLineNumber(content, debuggableMatch.index);
    findings.push({
      ruleId: 'ANDROID003',
      title: 'Android Debuggable Flag Enabled',
      severity: 'critical',
      category: 'native-config',
      filePath: file.relativePath,
      line,
      column: 1,
      snippet: getLineSnippet(content, line),
      message:
        'android:debuggable="true" exposes the app to runtime debugger attachment and memory inspection.',
      recommendation:
        'Remove android:debuggable="true" or set it to "false" in AndroidManifest.xml.',
      fixExample: `android:debuggable="false"`,
      autoFix: {
        description: 'Set android:debuggable="false"',
        apply: (text) =>
          text.replace(
            /android:debuggable\s*=\s*["']true["']/gi,
            'android:debuggable="false"'
          ),
      },
    });
  }

  const componentRegex =
    /<(activity|service|receiver|provider)\b([\s\S]*?)(?:\/>|<\/\1>)/gi;
  let compMatch: RegExpExecArray | null;
  while ((compMatch = componentRegex.exec(content)) !== null) {
    const block = compMatch[0];
    const tag = compMatch[1] ?? 'component';
    const isExported = /android:exported\s*=\s*["']true["']/i.test(block);
    const hasPermission = /android:permission\s*=/i.test(block);
    const isLauncher = /android\.intent\.action\.MAIN/i.test(block);

    if (isExported && !hasPermission && !isLauncher) {
      const line = findLineNumber(content, compMatch.index);
      findings.push({
        ruleId: 'ANDROID004',
        title: 'Exported Android Component Without Permission',
        severity: 'medium',
        category: 'native-config',
        filePath: file.relativePath,
        line,
        column: 1,
        snippet: getLineSnippet(content, line),
        message: `<${tag}> sets android:exported="true" without android:permission.`,
        recommendation:
          'Set android:exported="false" if internal, or guard exported components with android:permission.',
        fixExample: `<${tag} android:name=".MyComponent" android:exported="false" />`,
      });
    }
  }

  return findings;
}

/** Scans iOS Info.plist for insecure App Transport Security settings. */
export function scanIosInfoPlist(
  file: ScannedFile,
  content: string
): SecurityFinding[] {
  const atsPattern =
    /<key>\s*NSAllowsArbitraryLoads\s*<\/key>\s*<true\s*\/>/i;
  const match = atsPattern.exec(content);
  if (!match) {
    return [];
  }

  const line = findLineNumber(content, match.index);
  return [
    {
      ruleId: 'IOS001',
      title: 'iOS ATS NSAllowsArbitraryLoads Enabled',
      severity: 'high',
      category: 'native-config',
      filePath: file.relativePath,
      line,
      column: 1,
      snippet: getLineSnippet(content, line),
      message:
        'NSAllowsArbitraryLoads is set to <true/>, disabling App Transport Security TLS enforcement.',
      recommendation:
        'Set NSAllowsArbitraryLoads to <false/> and use HTTPS (or scope exceptions to NSExceptionDomains).',
      fixExample: `<key>NSAllowsArbitraryLoads</key>\n<false/>`,
      autoFix: {
        description: 'Set NSAllowsArbitraryLoads to <false/>',
        apply: (text) =>
          text.replace(
            /(<key>\s*NSAllowsArbitraryLoads\s*<\/key>\s*)<true\s*\/>/gi,
            '$1<false/>'
          ),
      },
    },
  ];
}

/** Scans Expo `app.json` / `app.config.*` for cleartext flags and secret extras. */
export function scanExpoConfig(
  file: ScannedFile,
  content: string
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  if (file.relativePath.endsWith('.json')) {
    try {
      const parsed = JSON.parse(content) as {
        expo?: {
          android?: { usesCleartextTraffic?: boolean };
          extra?: Record<string, unknown>;
        };
      };

      if (parsed.expo?.android?.usesCleartextTraffic === true) {
        findings.push({
          ruleId: 'EXPO001',
          title: 'Insecure Expo Configuration',
          severity: 'high',
          category: 'native-config',
          filePath: file.relativePath,
          line: 1,
          column: 1,
          snippet: '"usesCleartextTraffic": true',
          message: 'expo.android.usesCleartextTraffic is enabled in app.json.',
          recommendation:
            'Remove usesCleartextTraffic or set it to false and communicate over HTTPS.',
          fixExample: `"android": { "usesCleartextTraffic": false }`,
        });
      }

      for (const key of Object.keys(parsed.expo?.extra ?? {})) {
        if (SENSITIVE_EXTRA_KEY_PATTERN.test(key)) {
          findings.push({
            ruleId: 'EXPO001',
            title: 'Insecure Expo Configuration',
            severity: 'high',
            category: 'native-config',
            filePath: file.relativePath,
            line: 1,
            column: 1,
            snippet: `"${key}": ...`,
            message: `expo.extra.${key} is embedded publicly inside the client app manifest.`,
            recommendation:
              'Never place API secrets, tokens, or passwords in expo.extra; keep them on your backend.',
            fixExample: `// Keep only public non-secret configuration inside expo.extra`,
          });
        }
      }
    } catch {
      return findings;
    }
  }

  return findings;
}
