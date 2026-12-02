# rn-security-check

[![npm version](https://img.shields.io/npm/v/rn-security-check.svg)](https://www.npmjs.com/package/rn-security-check)
[![license](https://img.shields.io/npm/l/rn-security-check.svg)](./LICENSE)
[![node](https://img.shields.io/node/v/rn-security-check.svg)](https://nodejs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-Strict-3178c6.svg)](https://www.typescriptlang.org/)
[![Platforms](https://img.shields.io/badge/Platforms-React%20Native%20%7C%20Expo%20%7C%20Next.js%20%7C%20React.js-0ea5e9.svg)](#how-it-works)

**AST-powered security auditor & auto-fixer for React Native, Expo, Next.js, and React.js.**  
Run a single CLI command in local development or CI to catch insecure token storage, permissive `WebView` configs, Android/iOS manifest vulnerabilities, exposed `EXPO_PUBLIC_` / `NEXT_PUBLIC_` / `VITE_` secrets, cleartext HTTP endpoints, and React XSS sinks — complete with a **0–100 Security Score**, concrete fix snippets, `--fix` remediation, and **SARIF v2.1.0** output.

> Zero configuration required. Auto-detects **React Native**, **Expo**, **Next.js**, and **React Web** projects from `package.json` and native config files.

---

## Table of Contents

- [Why rn-security-check?](#why-rn-security-check)
- [How It Works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Sample Output](#sample-output)
- [Built-in Security Rules](#built-in-security-rules)
- [CLI Options](#cli-options)
- [Auto-Fix (`--fix`)](#auto-fix---fix)
- [Inline Suppressions & Configuration](#inline-suppressions--configuration)
- [GitHub Actions (SARIF)](#github-actions-sarif)
- [Programmatic API](#programmatic-api)
- [Troubleshooting](#troubleshooting)
- [Development & Publishing](#development--publishing)
- [License](#license)

---

## Why rn-security-check?

Generic linters and `npm audit` check dependencies, not the mobile and React mistakes that ship to production:

- **Mobile-first checks**: Catches unencrypted `AsyncStorage` / `MMKV` tokens, permissive `<WebView>` props, unvalidated `Linking.openURL()`, `AndroidManifest.xml` cleartext/backup/debuggable/exported flags, `Info.plist` `NSAllowsArbitraryLoads`, and `app.json` public extras.
- **React & Next.js checks**: Catches `dangerouslySetInnerHTML` without sanitization, `eval` / `new Function`, `target="_blank"` tabnabbing, DOM sinks, and `EXPO_PUBLIC_*` / `NEXT_PUBLIC_*` / `VITE_*` / `REACT_APP_*` variables with secret names.
- **Low noise by design**: Parses TypeScript/JSX with the TypeScript compiler AST (ignores comments, respects `if (__DEV__)` console guards, recognizes `new MMKV({ encryptionKey })`, and excludes localhost HTTP).

---

## How It Works

```text
                      pnpm exec rn-security-check .
                                    │
          ┌─────────────────────────┼─────────────────────────┐
          ▼                         ▼                         ▼
   Project Detector          TypeScript AST            Native & Config Scanners
   • package.json            • TS / TSX / JS / JSX     • AndroidManifest.xml
   • Expo / RN / Next / Web  • Storage, Logging, XSS   • iOS Info.plist
                             • WebView, Links, Secrets • app.json / .env / .gitignore
          └─────────────────────────┼─────────────────────────┘
                                    ▼
                        Severity Scoring & Suppressions
                        • rnsec-ignore & config filters
                        • Security Score (0–100) + Grade (A–F)
                                    │
          ┌─────────────────────────┼─────────────────────────┐
          ▼                         ▼                         ▼
   Terminal Report             --fix Engine              JSON / SARIF v2.1.0
   Colored findings + code     Deterministic safe edits  GitHub Code Scanning CI
```

---

## Requirements

- **Node.js** `>= 18.18.0`
- Works with **pnpm**, **npm**, and **yarn**

---

## Installation

Install as a dev dependency in your React Native, Expo, or React.js project:

```bash
# pnpm (recommended)
pnpm add -D rn-security-check

# npm
npm install -D rn-security-check

# yarn
yarn add -D rn-security-check
```

Or run on demand without installing:

```bash
pnpm dlx rn-security-check
# or
npx rn-security-check
```

---

## Quick Start

Scan your current project:

```bash
pnpm exec rn-security-check
# Short alias:
pnpm exec rnsec
```

Add convenient scripts to your `package.json`:

```json
{
  "scripts": {
    "security": "rn-security-check . --fail-on high",
    "security:fix": "rn-security-check . --fix"
  }
}
```

---

## Sample Output

```text
rn-security-check  (react-native, expo)
────────────────────────────────────────────────────────────
Scanned 42 files in 38ms
Security Score: 76/100 (Grade C)
Findings: 3 total (0 critical, 2 high, 1 medium, 0 low)

  1. [HIGH] RN001 Insecure Token or Secret Storage
     Location: src/services/auth.ts:14:5
     Code:     await AsyncStorage.setItem('auth_token', token);
     Issue:    Storing "auth_token" in AsyncStorage leaves sensitive data unencrypted on device storage.
     Fix:      Use expo-secure-store, react-native-keychain, or MMKV configured with a hardware-stored encryptionKey.
     Example:
       import * as SecureStore from 'expo-secure-store';
       await SecureStore.setItemAsync("auth_token", value);

  2. [HIGH] ANDROID001 Android Cleartext Traffic Allowed (auto-fixable)
     Location: android/app/src/main/AndroidManifest.xml:8:1
     Code:     android:usesCleartextTraffic="true"
     Issue:    android:usesCleartextTraffic="true" permits unencrypted HTTP connections across the Android app.
     Fix:      Set android:usesCleartextTraffic="false" and use HTTPS (or a debug-only network_security_config.xml).
     Example:
       android:usesCleartextTraffic="false"

Tip: 1 issue(s) can be auto-fixed. Run with --fix to apply safe remediations.
```

---

## Built-in Security Rules

| Rule ID | Severity | Category | What It Checks | Auto-Fix |
| :--- | :--- | :--- | :--- | :---: |
| `RN001` | `high` | Storage | Sensitive keys (`token`, `jwt`, `password`, `secret`) stored in `AsyncStorage` or unencrypted `MMKV`. | — |
| `RN002` | `medium` | Logging | `console.*` logging sensitive identifiers without an `if (__DEV__)` guard. | — |
| `RN003` | `high` | WebView | `<WebView>` using `originWhitelist={['*']}`, `allowFileAccess`, `allowUniversalAccessFromFileURLs`, or `mixedContentMode="always"`. | — |
| `RN004` | `high` | Network | Dynamic `Linking.openURL(url)` without URL scheme allowlist validation (`https://`). | — |
| `REACT001` | `high` | XSS | `dangerouslySetInnerHTML` without `DOMPurify.sanitize()` / `sanitize()`. | — |
| `REACT002` | `critical` | XSS | `eval()` and `new Function()` dynamic code execution. | — |
| `REACT003` | `medium` | XSS | `<a target="_blank">` missing `rel="noopener noreferrer"`. | Yes |
| `REACT004` | `high` | XSS | Direct assignments to `.innerHTML`, `.outerHTML`, or `document.write()`. | — |
| `NET001` | `medium` | Network | Non-localhost cleartext `http://` URLs. | — |
| `SEC001` | `critical` | Secrets | Hardcoded Private Keys, AWS `AKIA`, Stripe `sk_live_`, GitHub, OpenAI, Slack, or Google API keys. | — |
| `SEC002` | `high` | Secrets | `EXPO_PUBLIC_*`, `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*` variables with secret-like names. | — |
| `ANDROID001` | `high` | Native Config | `android:usesCleartextTraffic="true"` in `AndroidManifest.xml`. | Yes |
| `ANDROID002` | `medium` | Native Config | `android:allowBackup="true"` in `AndroidManifest.xml`. | Yes |
| `ANDROID003` | `critical` | Native Config | `android:debuggable="true"` in `AndroidManifest.xml`. | Yes |
| `ANDROID004` | `medium` | Native Config | Non-launcher `<activity\|service\|receiver\|provider>` with `android:exported="true"` and no `android:permission`. | — |
| `IOS001` | `high` | Native Config | `NSAllowsArbitraryLoads` set to `<true/>` in `Info.plist`. | Yes |
| `EXPO001` | `high` | Native Config | `app.json` enabling `usesCleartextTraffic` or placing secrets in `expo.extra`. | — |
| `GIT001` | `high` | Git | `.gitignore` missing `.env` / `.env*.local` ignore rules. | Yes |
| `GIT002` | `high` | Secrets | Public client-prefixed secret variables inside local `.env` files. | — |

List all rules from the CLI anytime:

```bash
pnpm exec rnsec --rules
```

---

## CLI Options

```text
rn-security-check [dir] [options]

Options:
  --format <pretty|json|sarif>              Output format (default: pretty)
  --fail-on <critical|high|medium|low|none> Exit code 1 threshold (default: high)
  --fix                                     Apply safe automatic fixes
  --dry-run                                 Preview auto-fixes without writing files
  --ignore <rule1,rule2>                    Comma-separated rule IDs to skip
  --only <rule1,rule2>                      Run only specific rule IDs
  --config <path>                           Custom JSON config file path
  --rules                                   List all built-in security rules
  --no-color                                Disable ANSI colors
  -h, --help                                Show help
```

---

## Auto-Fix (`--fix`)

Preview what will be fixed without modifying any files:

```bash
pnpm exec rnsec --dry-run
```

Apply safe deterministic fixes automatically (`REACT003`, `ANDROID001`–`ANDROID003`, `IOS001`, `GIT001`):

```bash
pnpm exec rnsec --fix
```

---

## Inline Suppressions & Configuration

Suppress intentional lines with `rnsec-ignore` (rule-specific or all rules):

```ts
// rnsec-ignore NET001
const legacyEndpoint = 'http://internal-intranet.local/status';

const devEndpoint = 'http://192.168.1.50:8080'; // rnsec-ignore
```

Or in XML files (`AndroidManifest.xml` / `Info.plist`):

```xml
<!-- rnsec-ignore ANDROID002 -->
<application android:allowBackup="true" />
```

Or add `rn-security-check.config.json` (or `.rnsecrc.json`) at your project root:

```json
{
  "ignoreRules": ["RN002"],
  "ignorePaths": ["src/legacy", "scripts"],
  "failOn": "high"
}
```

---

## GitHub Actions (SARIF)

Upload findings directly to the GitHub **Security > Code scanning** tab:

```yaml
name: Security Check
on: [push, pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: pnpm/action-setup@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: pnpm dlx rn-security-check . --format sarif --fail-on none > results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

---

## Programmatic API

```ts
import {
  applyFixes,
  exceedsFailThreshold,
  formatPrettyReport,
  scanProject,
} from 'rn-security-check';

const report = scanProject({
  rootDir: process.cwd(),
  ignoreRules: ['RN002'],
});

console.log(formatPrettyReport(report));

if (report.summary.fixable > 0) {
  const result = applyFixes({
    rootDir: process.cwd(),
    findings: report.findings,
  });
  console.log(`Fixed ${result.appliedCount} issue(s).`);
}

if (exceedsFailThreshold(report.findings, 'high')) {
  process.exit(1);
}
```

---

## Troubleshooting

### Only want warnings without failing CI?
Pass `--fail-on none` (or `"failOn": "none"` in `rn-security-check.config.json`):
```bash
pnpm exec rnsec --fail-on none
```

### Need to allow local device IP HTTP during LAN debugging?
Add `// rnsec-ignore NET001` above the local LAN URL or ignore `NET001` only in dev scripts via `ignorePaths`.

### False positive on `MMKV`?
`RN001` automatically skips `MMKV` instances initialized with `encryptionKey` (`new MMKV({ id: 'auth', encryptionKey })`).

---

## Development & Publishing

```bash
pnpm install
pnpm run typecheck
pnpm test
pnpm run build
```

---

## License

[MIT](./LICENSE) © rezasalehidev
