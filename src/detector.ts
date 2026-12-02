import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { ProjectPlatform, ProjectProfile } from './types.js';

interface RawPackageJson {
  name?: unknown;
  dependencies?: Record<string, unknown>;
  devDependencies?: Record<string, unknown>;
}

function collectDependencies(pkg: RawPackageJson): Set<string> {
  const deps = new Set<string>();
  for (const key of Object.keys(pkg.dependencies ?? {})) {
    deps.add(key);
  }
  for (const key of Object.keys(pkg.devDependencies ?? {})) {
    deps.add(key);
  }
  return deps;
}

function detectPlatforms(
  rootDir: string,
  deps: Set<string>
): ProjectPlatform[] {
  const platforms = new Set<ProjectPlatform>();

  if (deps.has('expo') || existsSync(join(rootDir, 'app.json'))) {
    platforms.add('expo');
  }
  if (
    deps.has('react-native') ||
    existsSync(join(rootDir, 'android/app/src/main/AndroidManifest.xml')) ||
    existsSync(join(rootDir, 'ios'))
  ) {
    platforms.add('react-native');
  }
  if (deps.has('next')) {
    platforms.add('nextjs');
  }
  if (deps.has('react') || deps.has('react-dom') || deps.has('vite')) {
    platforms.add('react-web');
  }

  if (platforms.size === 0) {
    platforms.add('react-native');
    platforms.add('react-web');
  }

  return Array.from(platforms);
}

/** Inspects `package.json` and project markers to detect RN/Expo/React platforms. */
export function detectProjectProfile(rootDir: string): ProjectProfile {
  const pkgPath = join(rootDir, 'package.json');
  let pkg: RawPackageJson = {};

  if (existsSync(pkgPath)) {
    try {
      pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as RawPackageJson;
    } catch {
      pkg = {};
    }
  }

  const dependencies = collectDependencies(pkg);
  const platforms = detectPlatforms(rootDir, dependencies);
  const packageName = typeof pkg.name === 'string' ? pkg.name : null;

  return {
    rootDir,
    packageName,
    platforms,
    dependencies,
  };
}
