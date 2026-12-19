#!/usr/bin/env node
// Local end-to-end smoke test for the @sharkpipe npm packages (M34).
//
// Usage:
//   node npm/scripts/smoke.mjs [--binary <path>] [--version <ver>] [--demo <pcapng>] [--keep]
//
// What it does:
//   1. unit-checks stage.mjs helpers and the bin resolver (npm/cli/bin/_resolve.js)
//   2. builds a fake release "dist" directory: the real host binary archive plus
//      placeholder archives for the other platforms (no musl asset, so the
//      glibc fallback is exercised) and SHA256SUMS.txt
//   3. runs npm/scripts/stage.mjs on it and checks the staged packages
//   4. runs `npm pack` on every staged package and inspects the tarballs
//   5. installs the tarballs offline into a scratch consumer project and runs
//      the bin shims: summary (101 frames), sharkpipe-mcp --print-config,
//      exit-code propagation (--fail-on-severity info -> exit 2), and the
//      missing-platform-package error path
//   6. cleans up (scratch dirs live under <repo>/.tmp/)
//
// The sharkpipe binary defaults to target/agent-m34/debug, target/debug or
// target/release (override with --binary or SHARKPIPE_BINARY). Build it first:
//   cargo build -p sharkpipe-cli

import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..', '..');
const STAGE_SCRIPT = path.join(SCRIPT_DIR, 'stage.mjs');

const USAGE = `Usage: node npm/scripts/smoke.mjs [--binary <path>] [--version <ver>] [--demo <pcapng>] [--keep]`;

let passed = 0;

function ok(desc, cond, detail) {
  if (!cond) {
    throw new Error(`FAIL: ${desc}${detail ? ` — ${detail}` : ''}`);
  }
  passed += 1;
  console.log(`ok - ${desc}`);
}

function run(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, {
    encoding: 'utf8',
    maxBuffer: 128 * 1024 * 1024,
    ...opts,
  });
  if (res.error) throw new Error(`failed to spawn ${cmd}: ${res.error.message}`);
  return res;
}

function must(res, label) {
  if (res.status !== 0) {
    throw new Error(
      `${label} failed (exit ${res.status})\n--- stdout ---\n${res.stdout}\n--- stderr ---\n${res.stderr}`
    );
  }
  return res;
}

// Prefer invoking npm's CLI script through node: spawnSync of npm.cmd on
// Windows requires a shell, and a shell mangles paths with spaces.
function npmCliPath() {
  const candidates = [
    path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(
      path.dirname(process.execPath),
      '..',
      'lib',
      'node_modules',
      'npm',
      'bin',
      'npm-cli.js'
    ),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

function runNpm(args, opts = {}) {
  const cli = npmCliPath();
  if (cli) return run(process.execPath, [cli, ...args], opts);
  return run('npm', args, { ...opts, shell: process.platform === 'win32' });
}

// Run an npm-generated node_modules/.bin shim (a .cmd wrapper on Windows).
function runBin(binPath, args, cwd) {
  if (process.platform !== 'win32') return run(binPath, args, { cwd });
  const quote = (s) => (/[\s"&|<>^]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
  const line = [binPath, ...args].map(quote).join(' ');
  // The generated .cmd shim runs `node` from PATH. Prepend node's own
  // directory so the shim resolves even when the caller's PATH is unusual
  // (cmd.exe stops searching long/odd PATHs before reaching node).
  const env = { ...process.env };
  env.PATH = path.dirname(process.execPath) + ';' + (process.env.PATH || process.env.Path || '');
  return run(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', `"${line}"`], {
    cwd,
    env,
    windowsVerbatimArguments: true,
  });
}

function workspaceVersion() {
  try {
    const toml = fs.readFileSync(path.join(REPO_ROOT, 'Cargo.toml'), 'utf8');
    const m = /^\[workspace\.package\][\s\S]*?^version\s*=\s*"([^"]+)"/m.exec(toml);
    return m ? m[1] : null;
  } catch {
    return null;
  }
}

function findBinary(explicit) {
  const exe = process.platform === 'win32' ? 'sharkpipe.exe' : 'sharkpipe';
  const candidates = [
    explicit,
    process.env.SHARKPIPE_BINARY,
    path.join(REPO_ROOT, 'target', 'agent-m34', 'debug', exe),
    path.join(REPO_ROOT, 'target', 'debug', exe),
    path.join(REPO_ROOT, 'target', 'release', exe),
    path.join(REPO_ROOT, 'target', 'agent-m34', 'release', exe),
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c) && fs.statSync(c).isFile()) return path.resolve(c);
  }
  throw new Error(
    `sharkpipe binary not found (looked in: ${candidates.join(', ')}).\n` +
      'Build it first:  cargo build -p sharkpipe-cli\n' +
      'or pass --binary <path> / set SHARKPIPE_BINARY.'
  );
}

function writeJson(file, value) {
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + '\n', 'utf8');
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// --- minimal stored-ZIP writer (no compression, zero deps) -----------------
// Needed for the fake Windows zip on non-Windows hosts where `zip` may not be
// installed. Windows' bsdtar and Linux's unzip both read stored entries.

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? (0xedb88320 ^ (c >>> 1)) >>> 0 : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = (CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8)) >>> 0;
  }
  return (c ^ 0xffffffff) >>> 0;
}

function writeZip(entries, destPath) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const crc = crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); // local file header signature
    local.writeUInt16LE(20, 4); // version needed to extract
    local.writeUInt16LE(0, 6); // flags
    local.writeUInt16LE(0, 8); // method: store
    local.writeUInt16LE(0, 10); // mod time
    local.writeUInt16LE(0x21, 12); // mod date: 1980-01-01
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18); // compressed size
    local.writeUInt32LE(data.length, 22); // uncompressed size
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28); // extra field length

    localParts.push(local, nameBuf, data);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); // central directory signature
    central.writeUInt16LE(0x0314, 4); // version made by: UNIX, 2.0
    central.writeUInt16LE(20, 6); // version needed
    central.writeUInt16LE(0, 8); // flags
    central.writeUInt16LE(0, 10); // method: store
    central.writeUInt16LE(0, 12); // mod time
    central.writeUInt16LE(0x21, 14); // mod date
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30); // extra length
    central.writeUInt16LE(0, 32); // comment length
    central.writeUInt16LE(0, 34); // disk number start
    central.writeUInt16LE(0, 36); // internal attrs
    central.writeUInt32LE((0o100755 << 16) >>> 0, 38); // external attrs
    central.writeUInt32LE(offset, 42); // relative offset of local header

    centralParts.push(central, nameBuf);
    offset += local.length + nameBuf.length + data.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // end of central directory signature
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // disk with central dir
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // comment length

  fs.writeFileSync(destPath, Buffer.concat([...localParts, centralBuf, eocd]));
}

// --- fake release assets ---------------------------------------------------

const PLATFORM_ARCHIVES = {
  'win32-x64': { suffix: 'windows-x86_64.zip', kind: 'zip', binary: 'sharkpipe.exe' },
  'linux-x64': { suffix: 'linux-x86_64.tar.gz', kind: 'tar', binary: 'sharkpipe' },
  'darwin-x64': { suffix: 'macos-x86_64.tar.gz', kind: 'tar', binary: 'sharkpipe' },
  'darwin-arm64': { suffix: 'macos-arm64.tar.gz', kind: 'tar', binary: 'sharkpipe' },
};
const PLATFORM_KEYS = ['win32-x64', 'linux-x64', 'darwin-x64', 'darwin-arm64'];

function buildFakeDist({ version, hostKey, binaryPath, work, licensePath, readmePath }) {
  const distDir = path.join(work, 'dist');
  fs.mkdirSync(distDir, { recursive: true });
  const license = fs.readFileSync(licensePath);
  const readme = fs.readFileSync(readmePath);
  const archiveNames = [];

  for (const key of PLATFORM_KEYS) {
    const spec = PLATFORM_ARCHIVES[key];
    const archiveName = `sharkpipe-v${version}-${spec.suffix}`;
    const archivePath = path.join(distDir, archiveName);
    const data =
      key === hostKey
        ? fs.readFileSync(binaryPath)
        : Buffer.from(`#!/bin/sh\necho "sharkpipe placeholder for ${key}"\n`, 'utf8');

    if (spec.kind === 'zip') {
      // The release Windows zip nests everything under a top-level folder.
      const base = `sharkpipe-v${version}-windows-x86_64`;
      writeZip(
        [
          { name: `${base}/${spec.binary}`, data },
          { name: `${base}/LICENSE`, data: license },
          { name: `${base}/README.md`, data: readme },
        ],
        archivePath
      );
    } else {
      // Flat tar.gz like the release workflow produces.
      const srcDir = path.join(work, `archive-src-${key}`);
      fs.mkdirSync(srcDir, { recursive: true });
      const binFile = path.join(srcDir, spec.binary);
      fs.writeFileSync(binFile, data);
      fs.chmodSync(binFile, 0o755);
      fs.writeFileSync(path.join(srcDir, 'LICENSE'), license);
      fs.writeFileSync(path.join(srcDir, 'README.md'), readme);
      must(
        run('tar', ['-czf', archivePath, '-C', srcDir, spec.binary, 'LICENSE', 'README.md']),
        `tar -czf ${archiveName}`
      );
    }
    archiveNames.push(archiveName);
  }

  archiveNames.sort();
  const sums = archiveNames
    .map((name) => `${sha256(fs.readFileSync(path.join(distDir, name)))}  ${name}`)
    .join('\n');
  fs.writeFileSync(path.join(distDir, 'SHA256SUMS.txt'), sums + '\n', 'utf8');
  return distDir;
}

// --- unit checks -----------------------------------------------------------

function unitChecks() {
  const req = createRequire(import.meta.url);
  const resolve = req(path.join(REPO_ROOT, 'npm', 'cli', 'bin', '_resolve.js'));

  ok('resolver: win32/x64 -> @sharkpipe/win32-x64', resolve.platformPackageName('win32', 'x64') === '@sharkpipe/win32-x64');
  ok('resolver: darwin/arm64 -> @sharkpipe/darwin-arm64', resolve.platformPackageName('darwin', 'arm64') === '@sharkpipe/darwin-arm64');
  ok('resolver: linux/x64 -> @sharkpipe/linux-x64', resolve.platformPackageName('linux', 'x64') === '@sharkpipe/linux-x64');
  ok('resolver: unsupported arch -> null', resolve.platformPackageName('linux', 'arm64') === null);
  ok('resolver: unsupported platform -> null', resolve.platformPackageName('freebsd', 'x64') === null);
  const unsupported = resolve.resolveBinary('plan9', 'x64');
  ok('resolver: unsupported platform reports a clear error', typeof unsupported.error === 'string' && unsupported.error.includes('no prebuilt binary'));
  const missingMsg = resolve.missingPlatformMessage('linux', 'x64');
  ok(
    'resolver: missing-package message names the package and fix',
    missingMsg.includes('@sharkpipe/linux-x64') && missingMsg.includes('npm install @sharkpipe/linux-x64')
  );
  ok('resolver: binary name is sharkpipe.exe only on win32', resolve.binaryName('win32') === 'sharkpipe.exe' && resolve.binaryName('linux') === 'sharkpipe');
  ok('resolver: signal exit code mapping', resolve.exitCodeForSignal('SIGTERM') === 128 + 15 || resolve.exitCodeForSignal('SIGTERM') === 1);
  ok('resolver: getter exposes the platform table', Object.keys(resolve.PLATFORMS).sort().join(',') === 'darwin,linux,win32');
}

async function stageUnitChecks() {
  const stageMod = await import(pathToFileURL(STAGE_SCRIPT).href);

  ok('stage: normalizeVersion accepts v0.6.0 and 0.6.0', (() => {
    const a = stageMod.normalizeVersion('v0.6.0');
    const b = stageMod.normalizeVersion('0.6.0');
    return a.version === '0.6.0' && a.tag === 'v0.6.0' && b.version === '0.6.0' && b.tag === 'v0.6.0';
  })());
  const badZipWin = stageMod.extractCommand('C:/x/a.zip', 'C:/out', 'win32');
  ok('stage: zip on win32 uses bsdtar (tar -xf)', badZipWin.command === 'tar' && badZipWin.args[0] === '-xf');
  const badZipLinux = stageMod.extractCommand('/x/a.zip', '/out', 'linux');
  ok('stage: zip on linux uses unzip', badZipLinux.command === 'unzip' && badZipLinux.args.includes('-o'));
  const tarLinux = stageMod.extractCommand('/x/a.tar.gz', '/out', 'linux');
  ok('stage: tar.gz uses tar -xzf on all platforms', tarLinux.command === 'tar' && tarLinux.args[0] === '-xzf' && stageMod.extractCommand('C:/x/a.tar.gz', 'C:/o', 'win32').args[0] === '-xzf');
  const sums = stageMod.parseSums('a'.repeat(64) + '  one.tar.gz\n' + 'b'.repeat(64) + ' *two.zip\n');
  ok('stage: parseSums handles "hash  file" and "hash *file"', sums.get('one.tar.gz') === 'a'.repeat(64) && sums.get('two.zip') === 'b'.repeat(64));
  ok('stage: publish order has main package last', stageMod.PUBLISH_ORDER[stageMod.PUBLISH_ORDER.length - 1] === 'cli' && stageMod.PLATFORM_ORDER.join(',') === PLATFORM_KEYS.join(','));
}

// --- main ------------------------------------------------------------------

async function main() {
  let binaryArg = null;
  let versionArg = null;
  let demoArg = null;
  let keep = false;
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--keep') keep = true;
    else if (a === '--binary') binaryArg = argv[++i];
    else if (a === '--version') versionArg = argv[++i];
    else if (a === '--demo') demoArg = argv[++i];
    else if (a === '--help' || a === '-h') {
      console.log(USAGE);
      return;
    } else {
      throw new Error(`unknown argument: ${a}\n${USAGE}`);
    }
  }

  const hostKey = `${process.platform}-${process.arch}`;
  if (!PLATFORM_KEYS.includes(hostKey)) {
    throw new Error(`smoke must run on a supported host platform (${PLATFORM_KEYS.join(', ')}); host is ${hostKey}`);
  }
  const version = versionArg || workspaceVersion() || '0.0.0';
  const demoPath = path.resolve(demoArg || path.join(REPO_ROOT, 'demo.pcapng'));
  if (!fs.existsSync(demoPath)) throw new Error(`demo capture not found: ${demoPath}`);
  const binaryPath = findBinary(binaryArg);
  const node = process.execPath;

  const licensePath = path.join(REPO_ROOT, 'LICENSE');
  const readmePath = path.join(REPO_ROOT, 'README.md');

  console.log(`[smoke] host=${hostKey} version=${version}`);
  console.log(`[smoke] binary=${binaryPath}`);
  console.log(`[smoke] demo=${demoPath}`);

  // Scratch dir under <repo>/.tmp (gitignored); fall back to the system temp dir.
  let work = null;
  let failed = false;
  try {
    const tmpRoot = path.join(REPO_ROOT, '.tmp');
    fs.mkdirSync(tmpRoot, { recursive: true });
    work = fs.mkdtempSync(path.join(tmpRoot, 'npm-smoke-'));
    console.log(`[smoke] work=${work}`);

    console.log('# unit checks');
    unitChecks();
    await stageUnitChecks();

    console.log('# build fake release assets');
    const distDir = buildFakeDist({
      version,
      hostKey,
      binaryPath,
      work,
      licensePath,
      readmePath,
    });
    ok('fake dist has SHA256SUMS.txt and 4 archives', fs.existsSync(path.join(distDir, 'SHA256SUMS.txt')) && fs.readdirSync(distDir).filter((f) => f.endsWith('.tar.gz') || f.endsWith('.zip')).length === 4);

    console.log('# run stage.mjs');
    const stagedDir = path.join(work, 'staged');
    const stageRes = run(node, [STAGE_SCRIPT, `v${version}`, distDir, stagedDir], { cwd: REPO_ROOT });
    must(stageRes, 'stage.mjs');
    const stageOut = stageRes.stdout;
    ok('stage: accepts v-prefixed version and stages', fs.existsSync(path.join(stagedDir, 'cli', 'package.json')));
    const orderSection = stageOut.slice(stageOut.indexOf('publish order'));
    const orderOk =
      orderSection.length > 0 &&
      ['@sharkpipe/win32-x64', '@sharkpipe/linux-x64', '@sharkpipe/darwin-x64', '@sharkpipe/darwin-arm64', '@sharkpipe/cli']
        .map((n) => orderSection.indexOf(n))
        .every((idx, i, arr) => idx >= 0 && (i === 0 || idx > arr[i - 1]));
    ok('stage: prints publish order (platform packages first, @sharkpipe/cli last)', orderOk, orderSection);

    for (const key of PLATFORM_KEYS) {
      const dir = path.join(stagedDir, key);
      const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
      ok(`stage: ${key} -> ${pkg.name}@${pkg.version}`, pkg.name === `@sharkpipe/${key}` && pkg.version === version);
      ok(`stage: ${key} declares os/cpu and has no scripts`, Array.isArray(pkg.os) && pkg.os.length === 1 && Array.isArray(pkg.cpu) && pkg.cpu.length === 1 && !pkg.scripts);
      const binPath = path.join(dir, 'binary', PLATFORM_ARCHIVES[key].binary);
      ok(`stage: ${key} binary present and non-empty`, fs.existsSync(binPath) && fs.statSync(binPath).size > 0);
      ok(`stage: ${key} LICENSE present`, fs.existsSync(path.join(dir, 'LICENSE')));
      if (key === hostKey) {
        ok(`stage: ${key} binary matches the local build`, sha256(fs.readFileSync(binPath)) === sha256(fs.readFileSync(binaryPath)));
      }
    }

    const cliDir = path.join(stagedDir, 'cli');
    const cliPkg = JSON.parse(fs.readFileSync(path.join(cliDir, 'package.json'), 'utf8'));
    ok('stage: cli is @sharkpipe/cli@' + version, cliPkg.name === '@sharkpipe/cli' && cliPkg.version === version);
    ok(
      'stage: cli optionalDependencies pinned to the same version',
      PLATFORM_KEYS.every((k) => cliPkg.optionalDependencies[`@sharkpipe/${k}`] === version) &&
        Object.keys(cliPkg.optionalDependencies).length === 4
    );
    ok('stage: cli bins', cliPkg.bin.sharkpipe === 'bin/sharkpipe.js' && cliPkg.bin['sharkpipe-mcp'] === 'bin/sharkpipe-mcp.js');
    ok(
      'stage: cli exposes the "cli" alias so npx @sharkpipe/cli <args> resolves a bin',
      cliPkg.name.replace(/^@[^/]+\//, '') === 'cli' && cliPkg.bin.cli === 'bin/sharkpipe.js'
    );
    ok('stage: cli carries mcpName for the MCP registry ownership proof', cliPkg.mcpName === 'io.github.therain2020/sharkpipe', String(cliPkg.mcpName));
    ok('stage: cli has no install scripts', !cliPkg.scripts || Object.keys(cliPkg.scripts).length === 0);
    ok('stage: cli ships bin/, README.md, LICENSE', fs.existsSync(path.join(cliDir, 'bin', 'sharkpipe.js')) && fs.existsSync(path.join(cliDir, 'bin', 'sharkpipe-mcp.js')) && fs.existsSync(path.join(cliDir, 'README.md')) && fs.existsSync(path.join(cliDir, 'LICENSE')));
    ok('stage: cli template version placeholder is gone', !JSON.stringify(cliPkg).includes('0.0.0') || version === '0.0.0');

    // --platform filter (used for local testing)
    const filteredDir = path.join(work, 'staged-filtered');
    const filterRes = run(node, [STAGE_SCRIPT, version, distDir, filteredDir, '--platform', 'linux-x64'], { cwd: REPO_ROOT });
    must(filterRes, 'stage.mjs --platform linux-x64');
    const filteredCli = JSON.parse(fs.readFileSync(path.join(filteredDir, 'cli', 'package.json'), 'utf8'));
    ok(
      'stage: --platform linux-x64 stages only that platform',
      fs.existsSync(path.join(filteredDir, 'linux-x64')) &&
        !fs.existsSync(path.join(filteredDir, 'win32-x64')) &&
        ['@sharkpipe/linux-x64'].join(',') === Object.keys(filteredCli.optionalDependencies).join(',')
    );

    // negative: corrupted archive must fail loudly
    const badDist = path.join(work, 'dist-bad');
    fs.cpSync(distDir, badDist, { recursive: true });
    fs.appendFileSync(path.join(badDist, `sharkpipe-v${version}-linux-x86_64.tar.gz`), Buffer.from([0]));
    const badRes = run(node, [STAGE_SCRIPT, version, badDist, path.join(work, 'staged-bad')], { cwd: REPO_ROOT });
    ok('stage: rejects a corrupted archive (sha256 mismatch)', badRes.status !== 0 && /sha256 mismatch/.test(badRes.stderr), `exit ${badRes.status}: ${badRes.stderr.trim()}`);

    // negative: missing required asset must fail loudly
    const missingDist = path.join(work, 'dist-missing');
    fs.cpSync(distDir, missingDist, { recursive: true });
    fs.rmSync(path.join(missingDist, `sharkpipe-v${version}-macos-arm64.tar.gz`));
    const missingRes = run(node, [STAGE_SCRIPT, version, missingDist, path.join(work, 'staged-missing')], { cwd: REPO_ROOT });
    ok('stage: rejects a missing required archive', missingRes.status !== 0 && /missing release asset/.test(missingRes.stderr), `exit ${missingRes.status}: ${missingRes.stderr.trim()}`);

    console.log('# npm pack');
    const tarballsDir = path.join(work, 'tarballs');
    fs.mkdirSync(tarballsDir, { recursive: true });
    const packSpecs = [
      ['win32-x64', 'sharkpipe-win32-x64'],
      ['linux-x64', 'sharkpipe-linux-x64'],
      ['darwin-x64', 'sharkpipe-darwin-x64'],
      ['darwin-arm64', 'sharkpipe-darwin-arm64'],
      ['cli', 'sharkpipe-cli'],
    ];
    const tarballs = {};
    for (const [key, baseName] of packSpecs) {
      const relDir = './staged/' + key;
      const res = runNpm(['pack', '--pack-destination', tarballsDir, relDir], { cwd: work });
      must(res, `npm pack ${key}`);
      const tgz = path.join(tarballsDir, `${baseName}-${version}.tgz`);
      ok(`npm pack: ${key} -> ${path.basename(tgz)}`, fs.existsSync(tgz), res.stderr);
      tarballs[key] = tgz;
    }

    const listTar = (tgz) => {
      const res = must(run('tar', ['-tzf', tgz]), `tar -tzf ${path.basename(tgz)}`);
      return res.stdout.split(/\r?\n/).filter(Boolean).map((l) => l.replace(/^\.\//, ''));
    };
    const cliEntries = listTar(tarballs.cli);
    ok(
      'tarball: cli contains shims, package.json, README, LICENSE',
      ['package/bin/sharkpipe.js', 'package/bin/sharkpipe-mcp.js', 'package/bin/_resolve.js', 'package/package.json', 'package/README.md', 'package/LICENSE'].every((e) => cliEntries.includes(e)),
      cliEntries.join(', ')
    );
    for (const key of PLATFORM_KEYS) {
      const entries = listTar(tarballs[key]);
      const expected = `package/binary/${PLATFORM_ARCHIVES[key].binary}`;
      ok(`tarball: ${key} contains ${expected} + LICENSE`, entries.includes(expected) && entries.includes('package/LICENSE'), entries.join(', '));
    }

    console.log('# offline install + shim checks');
    const cacheDir = path.join(work, 'npm-cache');
    const relTarball = (from, tgz) => './' + path.relative(from, tgz).replace(/\\/g, '/');
    const installEnv = { ...process.env, npm_config_update_notifier: 'false' };

    const consumer = path.join(work, 'consumer');
    fs.mkdirSync(consumer, { recursive: true });
    writeJson(path.join(consumer, 'package.json'), { name: 'sharkpipe-npm-smoke', version: '1.0.0', private: true });
    const installRes = runNpm(
      ['install', '--offline', '--no-audit', '--no-fund', '--ignore-scripts', '--cache', cacheDir, relTarball(consumer, tarballs.cli), relTarball(consumer, tarballs[hostKey])],
      { cwd: consumer, env: installEnv }
    );
    must(installRes, 'npm install tarballs');
    const scopeDir = path.join(consumer, 'node_modules', '@sharkpipe');
    const installed = fs.readdirSync(scopeDir).sort();
    ok(
      'install: @sharkpipe/cli + host platform package present',
      installed.includes('cli') && installed.includes(hostKey),
      installed.join(',')
    );
    ok('install: no foreign platform packages installed', installed.length === 2, installed.join(','));

    const cliShim = path.join(scopeDir, 'cli', 'bin', 'sharkpipe.js');
    const mcpShim = path.join(scopeDir, 'cli', 'bin', 'sharkpipe-mcp.js');
    const binName = process.platform === 'win32' ? 'sharkpipe.cmd' : 'sharkpipe';
    const binShim = path.join(consumer, 'node_modules', '.bin', binName);

    const sumRes = run(node, [cliShim, 'summary', demoPath], { cwd: consumer });
    ok('shim: sharkpipe.js summary exits 0', sumRes.status === 0, `exit ${sumRes.status}: ${sumRes.stderr}`);
    ok('shim: summary output contains "101 frames"', sumRes.stdout.includes('101 frames'), sumRes.stdout.slice(0, 200));

    const binRes = runBin(binShim, ['summary', demoPath], consumer);
    ok('shim: node_modules/.bin/sharkpipe summary exits 0', binRes.status === 0, `exit ${binRes.status}: ${binRes.stderr}`);
    ok('shim: .bin shim output contains "101 frames"', binRes.stdout.includes('101 frames'));

    const mcpRes = run(node, [mcpShim, '--print-config'], { cwd: consumer });
    ok('shim: sharkpipe-mcp.js --print-config exits 0', mcpRes.status === 0, `exit ${mcpRes.status}: ${mcpRes.stderr}`);
    let cfg = null;
    try {
      cfg = JSON.parse(mcpRes.stdout);
    } catch {
      cfg = null;
    }
    ok(
      'shim: sharkpipe-mcp --print-config prints MCP config JSON with args ["mcp"]',
      Boolean(cfg && cfg.mcpServers && cfg.mcpServers.sharkpipe && Array.isArray(cfg.mcpServers.sharkpipe.args) && cfg.mcpServers.sharkpipe.args[0] === 'mcp' && typeof cfg.mcpServers.sharkpipe.command === 'string'),
      mcpRes.stdout
    );
    const cfgCmd = cfg ? cfg.mcpServers.sharkpipe.command.replace(/\\/g, '/') : '';
    ok(
      `shim: mcp config command points at the @sharkpipe/${hostKey} binary`,
      cfgCmd.includes(`@sharkpipe/${hostKey}/binary/`),
      cfgCmd
    );

    const mcpBinName = process.platform === 'win32' ? 'sharkpipe-mcp.cmd' : 'sharkpipe-mcp';
    const mcpBinRes = runBin(path.join(consumer, 'node_modules', '.bin', mcpBinName), ['--print-config'], consumer);
    ok('shim: .bin/sharkpipe-mcp --print-config exits 0 and prints JSON', mcpBinRes.status === 0 && mcpBinRes.stdout.includes('"mcpServers"'), `exit ${mcpBinRes.status}: ${mcpBinRes.stderr}`);

    const gateRes = run(node, [cliShim, 'summary', demoPath, '--fail-on-severity', 'info'], { cwd: consumer });
    ok('shim: --fail-on-severity info propagates exit code 2', gateRes.status === 2, `exit ${gateRes.status}: ${gateRes.stderr}`);
    ok('shim: gate run still prints the summary', gateRes.stdout.includes('101 frames'));

    const gateBinRes = runBin(binShim, ['summary', demoPath, '--fail-on-severity', 'info'], consumer);
    ok('shim: .bin shim also propagates exit code 2', gateBinRes.status === 2, `exit ${gateBinRes.status}: ${gateBinRes.stderr}`);

    // missing platform package path: install only the main package
    const missingConsumer = path.join(work, 'consumer-missing');
    fs.mkdirSync(missingConsumer, { recursive: true });
    writeJson(path.join(missingConsumer, 'package.json'), { name: 'sharkpipe-npm-smoke-missing', version: '1.0.0', private: true });
    const missInstall = runNpm(
      ['install', '--offline', '--no-audit', '--no-fund', '--ignore-scripts', '--cache', cacheDir, relTarball(missingConsumer, tarballs.cli)],
      { cwd: missingConsumer, env: installEnv }
    );
    must(missInstall, 'npm install cli only');
    ok('missing-platform: platform package absent', !fs.existsSync(path.join(missingConsumer, 'node_modules', '@sharkpipe', hostKey)));
    const missShim = path.join(missingConsumer, 'node_modules', '@sharkpipe', 'cli', 'bin', 'sharkpipe.js');
    const missRes = run(node, [missShim, '--version'], { cwd: missingConsumer });
    ok('missing-platform: shim exits 1', missRes.status === 1, `exit ${missRes.status}`);
    ok(
      `missing-platform: stderr names @sharkpipe/${hostKey} and explains the fix`,
      missRes.stderr.includes(`@sharkpipe/${hostKey}`) &&
        /not installed/i.test(missRes.stderr) &&
        missRes.stderr.includes(`npm install @sharkpipe/${hostKey}`),
      missRes.stderr.trim()
    );
    const missMcpRes = run(node, [path.join(missingConsumer, 'node_modules', '@sharkpipe', 'cli', 'bin', 'sharkpipe-mcp.js'), '--print-config'], { cwd: missingConsumer });
    ok('missing-platform: mcp shim exits 1 with the same guidance', missMcpRes.status === 1 && missMcpRes.stderr.includes(`@sharkpipe/${hostKey}`));
  } catch (err) {
    failed = true;
    console.error('\nSMOKE FAILED: ' + (err && err.message ? err.message : String(err)));
  } finally {
    if (work && !keep) {
      try {
        fs.rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
      } catch (err) {
        console.warn(`warning: could not remove scratch dir ${work}: ${err.message}`);
      }
    } else if (work && keep) {
      console.log(`[smoke] kept scratch dir: ${work}`);
    }
  }

  if (failed) process.exit(1);
  console.log(`\nSMOKE OK — ${passed} checks passed`);
}

main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
