import { describe, expect, it } from 'vitest';
import { parseSourceAst } from '../src/astUtils.js';
import { runNetworkAndSecretRules } from '../src/rules/astNetworkAndSecrets.js';
import { runStorageAndLoggingRules } from '../src/rules/astStorageAndLogging.js';
import { runWebAndLinkRules } from '../src/rules/astWebAndLinks.js';
import type { ProjectProfile, ScannedFile } from '../src/types.js';

const MOCK_PROFILE: ProjectProfile = {
  rootDir: '/tmp/app',
  packageName: 'sample-app',
  platforms: ['react-native', 'expo'],
  dependencies: new Set(['react-native', 'expo']),
};

function createSourceCtx(filePath: string, content: string) {
  const file: ScannedFile = {
    absolutePath: `/tmp/app/${filePath}`,
    relativePath: filePath,
    kind: 'source',
  };
  return {
    file,
    content,
    sourceFile: parseSourceAst(file.absolutePath, content),
    profile: MOCK_PROFILE,
  };
}

describe('AST security rules', () => {
  it('flags insecure AsyncStorage token storage and unguarded console logs', () => {
    const code = `
      AsyncStorage.setItem('auth_token', token);
      console.log('user jwt:', jwtToken);
      if (__DEV__) {
        console.log('dev token:', token);
      }
    `;
    const findings = runStorageAndLoggingRules(createSourceCtx('auth.ts', code));

    expect(findings.map((f) => f.ruleId)).toEqual(['RN001', 'RN002']);
  });

  it('ignores MMKV when configured with encryptionKey', () => {
    const code = `
      const storage = new MMKV({ id: 'secure', encryptionKey: key });
      storage.set('auth_token', token);
    `;
    const findings = runStorageAndLoggingRules(
      createSourceCtx('secureStorage.ts', code)
    );
    expect(findings).toHaveLength(0);
  });

  it('detects insecure WebView, Linking.openURL, eval, and XSS sinks', () => {
    const code = `
      export function Screen({ url, html }: { url: string; html: string }) {
        eval('1+1');
        Linking.openURL(url);
        return (
          <>
            <WebView originWhitelist={['*']} allowFileAccess />
            <div dangerouslySetInnerHTML={{ __html: html }} />
            <a href={url} target="_blank">Open</a>
          </>
        );
      }
    `;
    const findings = runWebAndLinkRules(createSourceCtx('Screen.tsx', code));
    const ids = findings.map((f) => f.ruleId);

    expect(ids).toContain('REACT002');
    expect(ids).toContain('RN004');
    expect(ids).toContain('RN003');
    expect(ids).toContain('REACT001');
    expect(ids).toContain('REACT003');
  });

  it('allows localhost HTTP and bare protocol prefixes while flagging production HTTP and exposed env keys', () => {
    const code = `
      const prefix = 'http://';
      const local = 'http://localhost:3000/api';
      const prod = 'http://api.myprod.com/v1';
      const secret = process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY;
    `;
    const findings = runNetworkAndSecretRules(createSourceCtx('api.ts', code));

    expect(findings.map((f) => f.ruleId)).toEqual(['NET001', 'SEC002']);
  });
});
