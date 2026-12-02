import type * as ts from 'typescript';

/** Severity levels ordered from highest to lowest impact. */
export type Severity = 'critical' | 'high' | 'medium' | 'low';

/** Security rule categories. */
export type RuleCategory =
  | 'storage'
  | 'network'
  | 'webview'
  | 'secrets'
  | 'xss'
  | 'native-config'
  | 'logging'
  | 'git';

/** Detected target platforms/frameworks in the scanned project. */
export type ProjectPlatform = 'react-native' | 'expo' | 'nextjs' | 'react-web';

/** Supported report output formats. */
export type OutputFormat = 'pretty' | 'json' | 'sarif';

/** Fail threshold for CLI exit codes. */
export type FailThreshold = Severity | 'none';

/** Text replacement range used by deterministic auto-fixes. */
export interface TextEdit {
  start: number;
  end: number;
  replacement: string;
}

/** Auto-fix metadata attached to a finding when safe remediation is possible. */
export interface AutoFix {
  description: string;
  apply: (content: string) => string;
}

/** A single security issue discovered during scanning. */
export interface SecurityFinding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: RuleCategory;
  filePath: string;
  line: number;
  column: number;
  snippet: string;
  message: string;
  recommendation: string;
  fixExample: string;
  docsUrl?: string;
  autoFix?: AutoFix;
}

/** Metadata describing a registered security rule. */
export interface RuleDefinition {
  id: string;
  title: string;
  severity: Severity;
  category: RuleCategory;
  platforms: readonly ProjectPlatform[];
  description: string;
}

/** Summary of detected frameworks and config files in the target root. */
export interface ProjectProfile {
  rootDir: string;
  packageName: string | null;
  platforms: ProjectPlatform[];
  dependencies: Set<string>;
}

/** Discovered project file categorized for scanning. */
export interface ScannedFile {
  absolutePath: string;
  relativePath: string;
  kind: 'source' | 'manifest' | 'plist' | 'expo-config' | 'gitignore' | 'env';
}

/** Shared context passed to AST source rules. */
export interface SourceRuleContext {
  file: ScannedFile;
  content: string;
  sourceFile: ts.SourceFile;
  profile: ProjectProfile;
}

/** Optional configuration file (`rn-security-check.config.json` / `.rnsecrc.json`). */
export interface SecurityCheckConfig {
  ignoreRules?: string[];
  ignorePaths?: string[];
  failOn?: FailThreshold;
}

/** Options for programmatic `scanProject`. */
export interface ScanOptions {
  rootDir: string;
  ignoreRules?: string[];
  ignorePaths?: string[];
  onlyRules?: string[];
  configPath?: string;
}

/** Severity count breakdown and security score. */
export interface ScanSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  fixable: number;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  filesScanned: number;
  durationMs: number;
}

/** Complete output returned by `scanProject`. */
export interface ScanReport {
  profile: ProjectProfile;
  findings: SecurityFinding[];
  summary: ScanSummary;
}

/** Result returned by `applyFixes`. */
export interface FixResult {
  fixedFiles: string[];
  appliedCount: number;
}
