import type { RuleDefinition } from '../types.js';

/** Complete registry of all built-in security rules. */
export const RULE_DEFINITIONS: readonly RuleDefinition[] = [
  {
    id: 'RN001',
    title: 'Insecure Token or Secret Storage',
    severity: 'high',
    category: 'storage',
    platforms: ['react-native', 'expo'],
    description:
      'Sensitive credentials stored in AsyncStorage or unencrypted MMKV instead of hardware-backed SecureStore / Keychain.',
  },
  {
    id: 'RN002',
    title: 'Sensitive Data Logged to Console',
    severity: 'medium',
    category: 'logging',
    platforms: ['react-native', 'expo', 'react-web', 'nextjs'],
    description:
      'Logging tokens, passwords, or secrets to console can leak credentials via device logs or browser devtools.',
  },
  {
    id: 'RN003',
    title: 'Insecure WebView Configuration',
    severity: 'high',
    category: 'webview',
    platforms: ['react-native', 'expo'],
    description:
      'Permissive WebView flags (wildcard originWhitelist, file access, or mixedContentMode="always") expose app data.',
  },
  {
    id: 'RN004',
    title: 'Unvalidated Linking.openURL Call',
    severity: 'high',
    category: 'network',
    platforms: ['react-native', 'expo'],
    description:
      'Calling Linking.openURL with dynamic input without validating allowed schemes permits open redirects or scheme abuse.',
  },
  {
    id: 'REACT001',
    title: 'Unsanitized dangerouslySetInnerHTML',
    severity: 'high',
    category: 'xss',
    platforms: ['react-web', 'nextjs'],
    description:
      'Injecting raw HTML via dangerouslySetInnerHTML without sanitization creates Cross-Site Scripting (XSS) vulnerabilities.',
  },
  {
    id: 'REACT002',
    title: 'Dynamic Code Execution (eval / new Function)',
    severity: 'critical',
    category: 'xss',
    platforms: ['react-native', 'expo', 'react-web', 'nextjs'],
    description:
      'eval() and new Function() execute arbitrary strings as code and expand XSS / injection blast radius.',
  },
  {
    id: 'REACT003',
    title: 'External Link Missing rel="noopener noreferrer"',
    severity: 'medium',
    category: 'xss',
    platforms: ['react-web', 'nextjs'],
    description:
      'Links with target="_blank" without rel="noopener noreferrer" allow reverse tabnabbing in older browsers.',
  },
  {
    id: 'REACT004',
    title: 'Direct DOM HTML Sink Assignment',
    severity: 'high',
    category: 'xss',
    platforms: ['react-web', 'nextjs'],
    description:
      'Assigning innerHTML/outerHTML or calling document.write bypasses React escaping and risks DOM XSS.',
  },
  {
    id: 'NET001',
    title: 'Cleartext HTTP Endpoint',
    severity: 'medium',
    category: 'network',
    platforms: ['react-native', 'expo', 'react-web', 'nextjs'],
    description:
      'Plain HTTP URLs transmit data without TLS encryption and fail iOS App Transport Security / Android network rules.',
  },
  {
    id: 'SEC001',
    title: 'Hardcoded Secret or Private Key',
    severity: 'critical',
    category: 'secrets',
    platforms: ['react-native', 'expo', 'react-web', 'nextjs'],
    description:
      'API keys, private keys, and service secrets embedded in JS/TS bundles can be extracted from app binaries or browser bundles.',
  },
  {
    id: 'SEC002',
    title: 'Sensitive Client-Exposed Environment Variable',
    severity: 'high',
    category: 'secrets',
    platforms: ['react-native', 'expo', 'react-web', 'nextjs'],
    description:
      'EXPO_PUBLIC_*, NEXT_PUBLIC_*, VITE_*, and REACT_APP_* variables are bundled into public client code.',
  },
  {
    id: 'ANDROID001',
    title: 'Android Cleartext Traffic Allowed',
    severity: 'high',
    category: 'native-config',
    platforms: ['react-native', 'expo'],
    description:
      'android:usesCleartextTraffic="true" allows unencrypted HTTP traffic across the Android app.',
  },
  {
    id: 'ANDROID002',
    title: 'Android Auto-Backup Enabled',
    severity: 'medium',
    category: 'native-config',
    platforms: ['react-native', 'expo'],
    description:
      'android:allowBackup="true" can expose local app data through ADB or cloud backups.',
  },
  {
    id: 'ANDROID003',
    title: 'Android Debuggable Flag Enabled',
    severity: 'critical',
    category: 'native-config',
    platforms: ['react-native', 'expo'],
    description:
      'android:debuggable="true" allows attackers to attach debuggers and inspect app memory.',
  },
  {
    id: 'ANDROID004',
    title: 'Exported Android Component Without Permission',
    severity: 'medium',
    category: 'native-config',
    platforms: ['react-native', 'expo'],
    description:
      'Non-launcher Android components with android:exported="true" and no android:permission can be invoked by external apps.',
  },
  {
    id: 'IOS001',
    title: 'iOS ATS NSAllowsArbitraryLoads Enabled',
    severity: 'high',
    category: 'native-config',
    platforms: ['react-native', 'expo'],
    description:
      'NSAllowsArbitraryLoads=true disables iOS App Transport Security TLS enforcement globally.',
  },
  {
    id: 'EXPO001',
    title: 'Insecure Expo Configuration',
    severity: 'high',
    category: 'native-config',
    platforms: ['expo'],
    description:
      'Expo config enables cleartext traffic or places secret-like keys inside public expo.extra.',
  },
  {
    id: 'GIT001',
    title: '.gitignore Does Not Exclude .env Files',
    severity: 'high',
    category: 'git',
    platforms: ['react-native', 'expo', 'react-web', 'nextjs'],
    description:
      'Missing .env ignore rules increases the risk of committing environment secrets to version control.',
  },
  {
    id: 'GIT002',
    title: 'Sensitive Keys Found in Local .env File',
    severity: 'high',
    category: 'secrets',
    platforms: ['react-native', 'expo', 'react-web', 'nextjs'],
    description:
      'Client-prefixed secret variables or high-risk credentials detected inside an active .env file.',
  },
];

export const RULE_MAP = new Map<string, RuleDefinition>(
  RULE_DEFINITIONS.map((rule) => [rule.id, rule])
);
