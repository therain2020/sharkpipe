#!/usr/bin/env node
// Stage the @sharkpipe npm packages from GitHub Release assets.
//
// Usage:
//   node npm/scripts/stage.mjs <version> <distDir> <outDir> [--platform <os-arch>]...
//
//   <version>  Release version with or without a leading "v" (v0.6.0 / 0.6.0).
//   <distDir>  Directory holding the downloaded release assets for that tag:
//                sharkpipe-v<ver>-windows-x86_64.zip
//                sharkpipe-v<ver>-linux-x86_64.tar.gz           (glibc)
//                sharkpipe-v<ver>-linux-x86_64-musl.tar.gz      (optional, preferred)
//                sharkpipe-v<ver>-macos-x86_64.tar.gz
//                sharkpipe-v<ver>-macos-arm64.tar.gz
//                SHA256SUMS.txt
//   <outDir>   Directory to write the staged packages into (one subdir per
//              package): win32-x64/ linux-x64/ darwin-x64/ darwin-arm64/ cli/
//
// Options:
//   --platform <os-arch>   Stage only this platform (repeatable); the main
//                          package's optionalDependencies are filtered to match.
//                          Mainly for local testing.
//   --help
//
// The script is deterministic and fails loudly on missing assets, bad
// checksums, or archives that do not contain the expected binary. Templates
// live in npm/cli and npm/platforms/<os>-<arch> with version "0.0.0"; this
// script stamps the real version (main package + optionalDependencies).
//
// Zero dependencies, Node >= 18.

import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..', '..');

// Publish order: platform packages first, the main package last (so the main
// package's optionalDependencies already exist when it is published).
export const PLATFORM_ORDER = ['win32-x64', 'linux-x64', 'darwin-x64', 'darwin-arm64'];
export const PUBLISH_ORDER = [...PLATFORM_ORDER, 'cli'];

// Archive suffixes are appended to `sharkpipe-<tag>-` (tag includes the "v").
const PLATFORMS = {
  'win32-x64': {
    pkg: '@sharkpipe/win32-x64',
    binary: 'sharkpipe.exe',
    requiredArchives: ['windows-x86_64.zip'],
    optionalArchives: [],
  },
  'linux-x64': {
    pkg: '@sharkpipe/linux-x64',
    binary: 'sharkpipe',
    requiredArchives: ['linux-x86_64.tar.gz'],
    // The static musl build is experimental: prefer it when the release has
    // it, otherwise fall back to the glibc tarball.
    optionalArchives: ['linux-x86_64-musl.tar.gz'],
  },
  'darwin-x64': {
    pkg: '@sharkpipe/darwin-x64',
    binary: 'sharkpipe',
    requiredArchives: ['macos-x86_64.tar.gz'],
    optionalArchives: [],
  },
  'darwin-arm64': {
    pkg: '@sharkpipe/darwin-arm64',
    binary: 'sharkpipe',
    requiredArchives: ['macos-arm64.tar.gz'],
    optionalArchives: [],
  },
};

export class StageError extends Error {}

const USAGE = `Usage: node npm/scripts/stage.mjs <version> <distDir> <outDir> [--platform <os-arch>]...

  <version>  Release version, with or without leading "v" (e.g. v0.6.0 or 0.6.0)
  <distDir>  Directory with the downloaded release assets + SHA256SUMS.txt
  <outDir>   Output directory for staged packages (cli/, win32-x64/, ...)

  --platform <os-arch>  Stage only this platform (repeatable: ${PLATFORM_ORDER.join(', ')})
  --help                Show this help`;

export function normalizeVersion(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new StageError('missing version (expected e.g. v0.6.0 or 0.6.0)');
  }
  const raw = input.trim();
  const version = raw.startsWith('v') || raw.startsWith('V') ? raw.slice(1) : raw;
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new StageError(`invalid version '${input}': expected semver such as 0.6.0 or v0.6.0`);
  }
  return { version, tag: 'v' + version };
}

// Parse the aggregated SHA256SUMS.txt (`<sha256>  <filename>` per line, as
// produced by `sha256sum <files>`).
export function parseSums(text) {
  const sums = new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (!m) throw new StageError(`malformed line in SHA256SUMS.txt: '${rawLine}'`);
    const file = m[2].trim();
    sums.set(path.basename(file), m[1].toLowerCase());
  }
  return sums;
}

export function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

export function verifyArchive(file, sums) {
  const name = path.basename(file);
  if (!fs.existsSync(file)) {
    throw new StageError(`missing release asset: ${name}`);
  }
  const expected = sums.get(name);
  if (!expected) {
    throw new StageError(`${name} is not listed in SHA256SUMS.txt`);
  }
  const actual = sha256File(file);
  if (actual !== expected) {
    throw new StageError(
      `sha256 mismatch for ${name}: SHA256SUMS.txt says ${expected}, file is ${actual}`
    );
  }
  return { name, sha256: actual };
}

// Extraction command for a release archive.
//
// - .tar.gz: `tar -xzf` on every platform (GNU tar / bsdtar / macOS tar).
// - .zip: Windows ships bsdtar as `tar.exe`, which reads zip archives
//   (`tar -xf`). GNU tar on Linux cannot read zip, so non-Windows hosts use
//   `unzip` (installed on GitHub's ubuntu runners; the workflow ensures it).
export function extractCommand(archivePath, destDir, platform = process.platform) {
  const lower = archivePath.toLowerCase();
  if (lower.endsWith('.zip')) {
    if (platform === 'win32') {
      return { command: 'tar', args: ['-xf', archivePath, '-C', destDir] };
    }
    return { command: 'unzip', args: ['-o', '-q', archivePath, '-d', destDir] };
  }
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) {
    return { command: 'tar', args: ['-xzf', archivePath, '-C', destDir] };
  }
  throw new StageError(`unsupported archive type: ${path.basename(archivePath)}`);
}

export function extractArchive(archivePath, destDir, platform = process.platform) {
  fs.mkdirSync(destDir, { recursive: true });
  const { command, args } = extractCommand(archivePath, destDir, platform);
  const res = spawnSync(command, args, { encoding: 'utf8' });
  if (res.error) {
    const hint =
      command === 'unzip' ? ' (install unzip, e.g. `sudo apt-get install -y unzip`)' : '';
    throw new StageError(
      `failed to run '${command}' to extract ${path.basename(archivePath)}: ${res.error.message}${hint}`
    );
  }
  if (res.status !== 0) {
    throw new StageError(
      `'${command} ${args.join(' ')}' exited ${res.status}: ${(res.stderr || '').trim()}`
    );
  }
}

// Look for `fileName` at the extraction root (flat tarballs) or one directory
// deep (the Windows zip wraps everything in sharkpipe-v<TAG>-windows-x86_64/).
function findEntry(extractDir, fileName) {
  const direct = path.join(extractDir, fileName);
  if (fs.existsSync(direct) && fs.statSync(direct).isFile()) return direct;
  for (const entry of fs.readdirSync(extractDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const nested = path.join(extractDir, entry.name, fileName);
    if (fs.existsSync(nested) && fs.statSync(nested).isFile()) return nested;
  }
  return null;
}

function findLicense(extractDir) {
  for (const name of ['LICENSE', 'LICENSE.txt', 'LICENSE.md']) {
    const found = findEntry(extractDir, name);
    if (found) return found;
  }
  const repoLicense = path.join(REPO_ROOT, 'LICENSE');
  if (fs.existsSync(repoLicense)) return repoLicense;
  throw new StageError('LICENSE not found in the release archive or the repository root');
}

function writeJson(file, value) {
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + '\n', 'utf8');
}

function copyAt(src, dest, mode) {
  fs.copyFileSync(src, dest);
  if (mode !== undefined) {
    try {
      fs.chmodSync(dest, mode);
    } catch {
      // chmod is best-effort (no-op semantics on some filesystems)
    }
  }
}

function chooseArchive(key, tag, distDir, sums) {
  const spec = PLATFORMS[key];
  const names = (suffixes) => suffixes.map((s) => `sharkpipe-${tag}-${s}`);

  // Optional archives (musl) win when present. A listed-but-missing optional
  // archive means an incomplete download: fail loudly instead of silently
  // falling back.
  const optionalNames = names(spec.optionalArchives);
  const requiredNames = names(spec.requiredArchives);

  for (const name of optionalNames) {
    const file = path.join(distDir, name);
    if (fs.existsSync(file)) {
      return { name, file, kind: 'optional' };
    }
    if (sums.has(name)) {
      throw new StageError(`${name} is listed in SHA256SUMS.txt but missing from ${distDir}`);
    }
  }
  const requiredName = requiredNames[0];
  return { name: requiredName, file: path.join(distDir, requiredName), kind: 'required' };
}

function stagePlatformPackage({ key, version, binarySource, licenseSource, outDir }) {
  const spec = PLATFORMS[key];
  const dest = path.join(outDir, key);
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(path.join(dest, 'binary'), { recursive: true });
  const binDest = path.join(dest, 'binary', spec.binary);
  copyAt(binarySource, binDest, spec.binary === 'sharkpipe.exe' ? undefined : 0o755);
  fs.copyFileSync(licenseSource, path.join(dest, 'LICENSE'));

  const template = path.join(REPO_ROOT, 'npm', 'platforms', key, 'package.json');
  const manifest = JSON.parse(fs.readFileSync(template, 'utf8'));
  if (manifest.name !== spec.pkg) {
    throw new StageError(`template ${template} has name '${manifest.name}', expected '${spec.pkg}'`);
  }
  manifest.version = version;
  writeJson(path.join(dest, 'package.json'), manifest);
  return dest;
}

function stageCliPackage({ version, platforms, licenseSource, outDir }) {
  const dest = path.join(outDir, 'cli');
  const templateDir = path.join(REPO_ROOT, 'npm', 'cli');
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(path.join(dest, 'bin'), { recursive: true });

  for (const name of ['_resolve.js', 'sharkpipe.js', 'sharkpipe-mcp.js']) {
    copyAt(path.join(templateDir, 'bin', name), path.join(dest, 'bin', name), 0o755);
  }
  fs.copyFileSync(licenseSource, path.join(dest, 'LICENSE'));
  const readme = path.join(templateDir, 'README.md');
  if (fs.existsSync(readme)) fs.copyFileSync(readme, path.join(dest, 'README.md'));

  const manifest = JSON.parse(fs.readFileSync(path.join(templateDir, 'package.json'), 'utf8'));
  manifest.version = version;
  const pkgToKey = new Map(PLATFORM_ORDER.map((key) => [PLATFORMS[key].pkg, key]));
  const optional = {};
  for (const [pkgName] of Object.entries(manifest.optionalDependencies || {})) {
    const key = pkgToKey.get(pkgName);
    if (!key) {
      throw new StageError(`unknown optionalDependency '${pkgName}' in npm/cli/package.json`);
    }
    if (platforms.includes(key)) optional[pkgName] = version;
  }
  for (const key of platforms) {
    const pkgName = PLATFORMS[key].pkg;
    if (!(pkgName in optional)) {
      throw new StageError(`npm/cli/package.json is missing optionalDependency '${pkgName}'`);
    }
  }
  manifest.optionalDependencies = optional;
  for (const [binName, rel] of Object.entries(manifest.bin || {})) {
    if (!fs.existsSync(path.join(dest, rel))) {
      throw new StageError(`bin '${binName}' points to missing file '${rel}' in @sharkpipe/cli`);
    }
  }
  writeJson(path.join(dest, 'package.json'), manifest);
  return dest;
}

export function stage({
  versionInput,
  distDir,
  outDir,
  platforms = PLATFORM_ORDER,
  log = (line) => console.log(line),
}) {
  const { version, tag } = normalizeVersion(versionInput);
  for (const p of platforms) {
    if (!PLATFORM_ORDER.includes(p)) {
      throw new StageError(
        `unknown platform '${p}': expected one of ${PLATFORM_ORDER.join(', ')}`
      );
    }
  }
  const selected = PLATFORM_ORDER.filter((key) => platforms.includes(key));
  if (selected.length === 0) throw new StageError('no platforms selected');

  const sumsPath = path.join(distDir, 'SHA256SUMS.txt');
  if (!fs.existsSync(sumsPath)) {
    throw new StageError(`missing ${sumsPath} (did the release assets download completely?)`);
  }
  const sums = parseSums(fs.readFileSync(sumsPath, 'utf8'));
  if (sums.size === 0) throw new StageError('SHA256SUMS.txt has no entries');

  fs.mkdirSync(outDir, { recursive: true });
  const extractRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sharkpipe-stage-'));
  const staged = [];
  let licenseSource = null;

  try {
    log(`[stage] version: ${version} (tag ${tag})`);
    for (const key of selected) {
      const spec = PLATFORMS[key];
      const chosen = chooseArchive(key, tag, distDir, sums);
      const { sha256 } = verifyArchive(chosen.file, sums);
      log(
        `[stage] ${key}: ${chosen.name} (${chosen.kind}${chosen.kind === 'optional' ? ', preferred' : ''}) sha256 ok ${sha256}`
      );

      const extractDir = path.join(extractRoot, key);
      extractArchive(chosen.file, extractDir);

      const binSrc = findEntry(extractDir, spec.binary);
      if (!binSrc) {
        throw new StageError(
          `archive ${chosen.name} does not contain '${spec.binary}' (expected at the root or one directory deep)`
        );
      }
      if (fs.statSync(binSrc).size === 0) {
        throw new StageError(`binary '${spec.binary}' in ${chosen.name} is empty`);
      }
      if (!licenseSource) licenseSource = findLicense(extractDir);

      const dest = stagePlatformPackage({
        key,
        version,
        binarySource: binSrc,
        licenseSource: findLicense(extractDir),
        outDir,
      });
      log(`[stage] staged ${spec.pkg}@${version} -> ${dest}`);
      staged.push({ key, pkg: spec.pkg, dir: dest });
    }

    if (!licenseSource) licenseSource = path.join(REPO_ROOT, 'LICENSE');
    if (!fs.existsSync(licenseSource)) {
      throw new StageError('LICENSE not found (neither in the archives nor repository root)');
    }
    const cliDir = stageCliPackage({ version, platforms: selected, licenseSource, outDir });
    log(`[stage] staged @sharkpipe/cli@${version} -> ${cliDir}`);
    staged.push({ key: 'cli', pkg: '@sharkpipe/cli', dir: cliDir });
  } finally {
    fs.rmSync(extractRoot, { recursive: true, force: true });
  }

  log('[stage] publish order (platform packages first, main package last):');
  let step = 0;
  for (const key of ['win32-x64', 'linux-x64', 'darwin-x64', 'darwin-arm64', 'cli']) {
    const entry = staged.find((s) => s.key === key);
    if (!entry) continue;
    step += 1;
    log(`  ${step}. ${entry.pkg} (${entry.dir})`);
  }

  return { version, tag, staged };
}

function parseCliArgs(argv) {
  const positional = [];
  const platforms = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') return { help: true };
    if (arg === '--platform') {
      const value = argv[++i];
      if (!value) throw new StageError('--platform requires a value');
      platforms.push(value);
    } else if (arg.startsWith('--platform=')) {
      platforms.push(arg.slice('--platform='.length));
    } else if (arg.startsWith('-')) {
      throw new StageError(`unknown option: ${arg}`);
    } else {
      positional.push(arg);
    }
  }
  return { help: false, positional, platforms };
}

const invokedDirectly =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (invokedDirectly) {
  try {
    const parsed = parseCliArgs(process.argv.slice(2));
    if (parsed.help) {
      console.log(USAGE);
      process.exit(0);
    }
    if (parsed.positional.length !== 3) {
      console.error(USAGE);
      throw new StageError('expected 3 arguments: <version> <distDir> <outDir>');
    }
    const [versionInput, distDir, outDir] = parsed.positional;
    stage({
      versionInput,
      distDir,
      outDir,
      platforms: parsed.platforms.length > 0 ? parsed.platforms : PLATFORM_ORDER,
    });
  } catch (err) {
    console.error(`stage: error: ${err instanceof StageError ? err.message : err && err.stack ? err.stack : err}`);
    process.exit(1);
  }
}
