import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseSourceAst } from './astUtils.js';
import { detectProjectProfile } from './detector.js';
import { runNetworkAndSecretRules } from './rules/astNetworkAndSecrets.js';
import { runStorageAndLoggingRules } from './rules/astStorageAndLogging.js';
import { runWebAndLinkRules } from './rules/astWebAndLinks.js';
import {
  scanAndroidManifest,
  scanExpoConfig,
  scanIosInfoPlist,
} from './rules/nativeConfigs.js';
import { scanEnvFile, scanGitignore } from './rules/projectHygiene.js';
import { isFindingSuppressed } from './suppressions.js';
import type {
  FailThreshold,
  ProjectProfile,
  ScanOptions,
  ScannedFile,
  ScanReport,
  ScanSummary,
  SecurityCheckConfig,
  SecurityFinding,
  Severity,
} from './types.js';
import { discoverProjectFiles } from './walker.js';

const DEFAULT_CONFIG_FILENAMES = [
  'rn-security-check.config.json',
  '.rnsecrc.json',
] as const;

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const SEVERITY_PENALTY: Record<Severity, number> = {
  critical: 20,
  high: 10,
  medium: 4,
  low: 1,
};

/** Loads optional JSON config from disk if present. */
export function loadSecurityConfig(
  rootDir: string,
  explicitPath?: string
): SecurityCheckConfig {
  const candidates = explicitPath
    ? [resolve(rootDir, explicitPath)]
    : DEFAULT_CONFIG_FILENAMES.map((name) => join(rootDir, name));

  for (const candidate of candidates) {
    if (!existsSync(candidate)) {
      continue;
    }
    try {
      return JSON.parse(readFileSync(candidate, 'utf8')) as SecurityCheckConfig;
    } catch {
      return {};
    }
  }

  return {};
}

function scanSingleFile(
  file: ScannedFile,
  profile: ProjectProfile
): SecurityFinding[] {
  let content: string;
  try {
    content = readFileSync(file.absolutePath, 'utf8');
  } catch {
    return [];
  }

  let rawFindings: SecurityFinding[] = [];
  if (file.kind === 'source') {
    const sourceFile = parseSourceAst(file.absolutePath, content);
    const ctx = { file, content, sourceFile, profile };
    rawFindings = [
      ...runStorageAndLoggingRules(ctx),
      ...runWebAndLinkRules(ctx),
      ...runNetworkAndSecretRules(ctx),
    ];
  } else if (file.kind === 'manifest') {
    rawFindings = scanAndroidManifest(file, content);
  } else if (file.kind === 'plist') {
    rawFindings = scanIosInfoPlist(file, content);
  } else if (file.kind === 'expo-config') {
    rawFindings = scanExpoConfig(file, content);
  } else if (file.kind === 'gitignore') {
    rawFindings = scanGitignore(file, content);
  } else if (file.kind === 'env') {
    rawFindings = scanEnvFile(file, content);
  }

  const lines = content.split(/\r?\n/);
  return rawFindings.filter(
    (finding) => !isFindingSuppressed(lines, finding.line, finding.ruleId)
  );
}

function computeGrade(score: number): ScanSummary['grade'] {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

function buildSummary(
  findings: readonly SecurityFinding[],
  filesScanned: number,
  durationMs: number
): ScanSummary {
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let fixable = 0;
  let penalty = 0;

  for (const finding of findings) {
    if (finding.severity === 'critical') critical++;
    if (finding.severity === 'high') high++;
    if (finding.severity === 'medium') medium++;
    if (finding.severity === 'low') low++;
    if (finding.autoFix) fixable++;
    penalty += SEVERITY_PENALTY[finding.severity];
  }

  const score = Math.max(0, 100 - penalty);
  return {
    total: findings.length,
    critical,
    high,
    medium,
    low,
    fixable,
    score,
    grade: computeGrade(score),
    filesScanned,
    durationMs,
  };
}

/** Checks whether any finding meets or exceeds the configured fail threshold. */
export function exceedsFailThreshold(
  findings: readonly SecurityFinding[],
  threshold: FailThreshold
): boolean {
  if (threshold === 'none') {
    return false;
  }
  const minWeight = SEVERITY_ORDER[threshold];
  return findings.some((f) => SEVERITY_ORDER[f.severity] >= minWeight);
}

/** Scans a React Native, Expo, or React.js project and returns findings and score. */
export function scanProject(options: ScanOptions): ScanReport {
  const startedAt = Date.now();
  const rootDir = resolve(options.rootDir);
  const fileConfig = loadSecurityConfig(rootDir, options.configPath);

  const ignoreRules = new Set(
    [...(fileConfig.ignoreRules ?? []), ...(options.ignoreRules ?? [])].map(
      (id) => id.toUpperCase()
    )
  );
  const onlyRules = options.onlyRules?.length
    ? new Set(options.onlyRules.map((id) => id.toUpperCase()))
    : null;

  const ignorePaths = [
    ...(fileConfig.ignorePaths ?? []),
    ...(options.ignorePaths ?? []),
  ];

  const profile = detectProjectProfile(rootDir);
  const files = discoverProjectFiles(rootDir, ignorePaths);

  const allFindings: SecurityFinding[] = [];
  for (const file of files) {
    const fileFindings = scanSingleFile(file, profile);
    for (const finding of fileFindings) {
      const normalizedId = finding.ruleId.toUpperCase();
      if (ignoreRules.has(normalizedId)) {
        continue;
      }
      if (onlyRules && !onlyRules.has(normalizedId)) {
        continue;
      }
      allFindings.push(finding);
    }
  }

  allFindings.sort((a, b) => {
    const severityDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (severityDiff !== 0) {
      return severityDiff;
    }
    const pathDiff = a.filePath.localeCompare(b.filePath);
    if (pathDiff !== 0) {
      return pathDiff;
    }
    return a.line - b.line;
  });

  const durationMs = Date.now() - startedAt;
  return {
    profile,
    findings: allFindings,
    summary: buildSummary(allFindings, files.length, durationMs),
  };
}
