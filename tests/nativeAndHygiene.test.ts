import { describe, expect, it } from 'vitest';
import {
  scanAndroidManifest,
  scanExpoConfig,
  scanIosInfoPlist,
} from '../src/rules/nativeConfigs.js';
import { scanEnvFile, scanGitignore } from '../src/rules/projectHygiene.js';
import { isFindingSuppressed } from '../src/suppressions.js';
import type { ScannedFile } from '../src/types.js';

function makeFile(relativePath: string, kind: ScannedFile['kind']): ScannedFile {
  return {
    absolutePath: `/tmp/app/${relativePath}`,
    relativePath,
    kind,
  };
}

describe('native config & hygiene rules', () => {
  it('flags AndroidManifest cleartext, backup, debuggable, and exported components', () => {
    const xml = `
      <manifest>
        <application
          android:usesCleartextTraffic="true"
          android:allowBackup="true"
          android:debuggable="true">
          <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
              <action android:name="android.intent.action.MAIN" />
            </intent-filter>
          </activity>
          <receiver android:name=".LeakReceiver" android:exported="true" />
        </application>
      </manifest>
    `;
    const findings = scanAndroidManifest(
      makeFile('android/app/src/main/AndroidManifest.xml', 'manifest'),
      xml
    );

    expect(findings.map((f) => f.ruleId)).toEqual([
      'ANDROID001',
      'ANDROID002',
      'ANDROID003',
      'ANDROID004',
    ]);
  });

  it('flags NSAllowsArbitraryLoads in iOS Info.plist and provides autoFix', () => {
    const plist = `
      <dict>
        <key>NSAppTransportSecurity</key>
        <dict>
          <key>NSAllowsArbitraryLoads</key>
          <true/>
        </dict>
      </dict>
    `;
    const findings = scanIosInfoPlist(makeFile('ios/App/Info.plist', 'plist'), plist);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe('IOS001');
    expect(findings[0]?.autoFix?.apply(plist)).toContain('<false/>');
  });

  it('flags sensitive expo.extra and cleartext in app.json', () => {
    const appJson = JSON.stringify({
      expo: {
        android: { usesCleartextTraffic: true },
        extra: { apiSecret: '12345' },
      },
    });
    const findings = scanExpoConfig(makeFile('app.json', 'expo-config'), appJson);
    expect(findings).toHaveLength(2);
    expect(findings.every((f) => f.ruleId === 'EXPO001')).toBe(true);
  });

  it('flags missing .env in .gitignore and public secret keys in .env', () => {
    const gitFindings = scanGitignore(makeFile('.gitignore', 'gitignore'), 'node_modules\n');
    expect(gitFindings[0]?.ruleId).toBe('GIT001');
    expect(gitFindings[0]?.autoFix?.apply('node_modules\n')).toContain('.env');

    const envFindings = scanEnvFile(
      makeFile('.env', 'env'),
      'NEXT_PUBLIC_ADMIN_SECRET=supersecret\nPORT=3000\n'
    );
    expect(envFindings).toHaveLength(1);
    expect(envFindings[0]?.ruleId).toBe('GIT002');
  });

  it('respects inline rnsec-ignore suppressions', () => {
    const lines = [
      '// rnsec-ignore NET001',
      "const url = 'http://legacy.internal';",
      "const other = 'http://other.internal'; // rnsec-ignore",
    ];
    expect(isFindingSuppressed(lines, 2, 'NET001')).toBe(true);
    expect(isFindingSuppressed(lines, 2, 'SEC001')).toBe(false);
    expect(isFindingSuppressed(lines, 3, 'NET001')).toBe(true);
  });
});
