import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { applyFixes } from '../src/fixer.js';
import { formatJsonReport, formatSarifReport } from '../src/formatters.js';
import { exceedsFailThreshold, scanProject } from '../src/scanner.js';

const tempDirs: string[] = [];

function createTempProject(): string {
  const dir = mkdtempSync(join(tmpdir(), 'rnsec-test-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('scanProject, applyFixes & formatters', () => {
  it('scans a sample project, applies auto-fixes, and reduces findings', () => {
    const root = createTempProject();
    mkdirSync(join(root, 'src'), { recursive: true });
    mkdirSync(join(root, 'android/app/src/main'), { recursive: true });

    writeFileSync(
      join(root, 'package.json'),
      JSON.stringify({ name: 'demo', dependencies: { 'react-native': '0.76.0' } })
    );
    writeFileSync(join(root, '.gitignore'), 'node_modules\n');
    writeFileSync(
      join(root, 'android/app/src/main/AndroidManifest.xml'),
      '<manifest><application android:usesCleartextTraffic="true" /></manifest>'
    );
    writeFileSync(
      join(root, 'src/App.tsx'),
      `export const Link = () => <a href="https://example.com" target="_blank">Go</a>;`
    );

    const initial = scanProject({ rootDir: root });
    expect(initial.profile.platforms).toContain('react-native');
    expect(initial.summary.total).toBe(3);
    expect(initial.summary.fixable).toBe(3);
    expect(exceedsFailThreshold(initial.findings, 'high')).toBe(true);

    const json = JSON.parse(formatJsonReport(initial)) as {
      summary: { total: number };
    };
    expect(json.summary.total).toBe(3);

    const sarif = JSON.parse(formatSarifReport(initial)) as {
      version: string;
      runs: Array<{ results: unknown[] }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.results).toHaveLength(3);

    const fixed = applyFixes({ rootDir: root, findings: initial.findings });
    expect(fixed.appliedCount).toBe(3);
    expect(readFileSync(join(root, '.gitignore'), 'utf8')).toContain('.env');

    const afterFix = scanProject({ rootDir: root });
    expect(afterFix.summary.total).toBe(0);
    expect(afterFix.summary.score).toBe(100);
    expect(afterFix.summary.grade).toBe('A');
  });
});
