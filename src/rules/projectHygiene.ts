import type { ScannedFile, SecurityFinding } from '../types.js';

const ENV_IGNORE_PATTERN = /^\s*\.env(\*|\.\*)?(\s|$)/m;
const CLIENT_SECRET_ENV_LINE =
  /^\s*((?:EXPO_PUBLIC|NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|DATABASE_URL|ADMIN_KEY|MASTER_KEY)[A-Z0-9_]*)\s*=\s*(.+)$/i;

/** Checks `.gitignore` to ensure `.env` files are excluded from version control. */
export function scanGitignore(
  file: ScannedFile,
  content: string
): SecurityFinding[] {
  if (ENV_IGNORE_PATTERN.test(content)) {
    return [];
  }

  return [
    {
      ruleId: 'GIT001',
      title: '.gitignore Does Not Exclude .env Files',
      severity: 'high',
      category: 'git',
      filePath: file.relativePath,
      line: 1,
      column: 1,
      snippet: '.gitignore (missing .env rule)',
      message: '.gitignore does not contain an entry ignoring .env files.',
      recommendation:
        'Add .env and .env*.local to .gitignore before committing credentials.',
      fixExample: `.env\n.env*.local`,
      autoFix: {
        description: 'Append .env and .env*.local rules to .gitignore',
        apply: (text) => {
          if (ENV_IGNORE_PATTERN.test(text)) {
            return text;
          }
          const suffix = text.endsWith('\n') || text.length === 0 ? '' : '\n';
          return `${text}${suffix}\n# Environment secrets\n.env\n.env*.local\n`;
        },
      },
    },
  ];
}

/** Checks `.env*` files for client-prefixed secret variables. */
export function scanEnvFile(
  file: ScannedFile,
  content: string
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((rawLine, index) => {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      return;
    }

    const match = CLIENT_SECRET_ENV_LINE.exec(line);
    if (!match) {
      return;
    }

    const keyName = match[1] ?? 'UNKNOWN_KEY';
    findings.push({
      ruleId: 'GIT002',
      title: 'Sensitive Keys Found in Local .env File',
      severity: 'high',
      category: 'secrets',
      filePath: file.relativePath,
      line: index + 1,
      column: 1,
      snippet: `${keyName}=***`,
      message: `${keyName} uses a public client prefix and will be bundled into client JavaScript.`,
      recommendation:
        'Rename the variable without EXPO_PUBLIC_ / NEXT_PUBLIC_ / VITE_ / REACT_APP_ and use it server-side only.',
      fixExample: `# Server-only:\nAPI_SECRET=your_value`,
    });
  });

  return findings;
}
