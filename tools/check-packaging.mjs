#!/usr/bin/env node
// Validation for milestone M35 packaging templates + server.json.
//
// Usage: node tools/check-packaging.mjs
//
// Checks:
//   1. Every placeholder used in packaging/** is known to tools/gen-packaging.mjs.
//   2. A dry-run render with a fake SHA256SUMS.txt substitutes every placeholder
//      (no "{{" left in any output) for both "v0.6.0" and "0.6.0" inputs.
//   3. Rendered scoop JSON parses and has the required fields/values.
//   4. Rendered winget YAML files parse (PyYAML when available, otherwise a
//      built-in structural fallback) and have the required manifest fields.
//   5. Rendered Homebrew formula has the expected DSL structure and balanced blocks.
//   6. The generator fails loudly when a needed hash is missing or a placeholder
//      is unknown.
//   7. Repo-root server.json is valid JSON with the fields the MCP registry
//      requires for an npm stdio package.
// Zero npm dependencies: Node built-ins only (+ optional system Python/PyYAML).
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import {
  PACKAGING_DIR,
  REPO_ROOT,
  TEMPLATES,
  assetNames,
  buildVars,
  normalizeVersion,
  parseSums,
  releaseTag,
  renderAll,
  renderTemplate,
} from './gen-packaging.mjs';

const failures = [];
const passes = [];
function check(cond, name, detail = '') {
  if (cond) {
    passes.push(name);
  } else {
    failures.push(detail ? `${name}: ${detail}` : name);
  }
}

const VERSION = '0.6.0';
const TAG = releaseTag(VERSION);
const NAMES = assetNames(TAG);
const FAKE = {
  [NAMES.win64]: 'a'.repeat(64),
  [NAMES.macosX64]: 'b'.repeat(64),
  [NAMES.macosArm64]: 'c'.repeat(64),
  // Extras that the generator must ignore (linux glibc + musl).
  [`sharkpipe-${TAG}-linux-x86_64.tar.gz`]: 'd'.repeat(64),
  [`sharkpipe-${TAG}-linux-x86_64-musl.tar.gz`]: 'e'.repeat(64),
};
const FAKE_SUMS_TEXT = [...Object.entries(FAKE)]
  .map(([name, hash]) => `${hash}  ${name}`)
  .join('\n') + '\n';

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}

// ---------------------------------------------------------------------------
// 1. Placeholder coverage
// ---------------------------------------------------------------------------
const vars = buildVars(VERSION, parseSums(FAKE_SUMS_TEXT));
const knownKeys = new Set(Object.keys(vars));
const usedKeys = new Set();
for (const file of walk(PACKAGING_DIR)) {
  const text = readFileSync(file, 'utf8');
  const found = new Set([...text.matchAll(/\{\{([A-Z0-9_]+)\}\}/g)].map((m) => m[1]));
  for (const key of found) {
    usedKeys.add(key);
    check(knownKeys.has(key), `placeholder {{${key}}} in ${file} is provided by the generator`);
  }
}
for (const key of knownKeys) {
  check(usedKeys.has(key), `generator variable ${key} is used by at least one template`);
}
check(normalizeVersion('v0.6.0') === VERSION, 'normalizeVersion strips leading v');
check(normalizeVersion('0.6.0') === VERSION, 'normalizeVersion accepts bare version');
check(normalizeVersion(TAG) === VERSION, 'normalizeVersion accepts release tag');

// ---------------------------------------------------------------------------
// 2. Dry-run render with fake SHA256SUMS
// ---------------------------------------------------------------------------
const tmp = mkdtempSync(join(tmpdir(), 'sharkpipe-packaging-check-'));
let rendered;
try {
  const sumsV = parseSums(FAKE_SUMS_TEXT);
  rendered = renderAll(TAG, sumsV, tmp);
  const renderedBare = renderAll(VERSION, sumsV, join(tmp, 'bare'));
  check(rendered.length === TEMPLATES.length, 'renderAll renders every template');
  check(
    rendered.every((r) => r.content === renderedBare.find((b) => b.template === r.template).content),
    'render output identical for "v0.6.0" and "0.6.0" inputs',
  );
  for (const r of rendered) {
    check(!/\{\{/.test(r.content), `${r.output} has no leftover placeholders`);
  }
  // ensure musl/linux hashes are not required
  const noLinux = parseSums([FAKE[NAMES.win64], FAKE[NAMES.macosX64], FAKE[NAMES.macosArm64]]
    .map((h, i) => `${h}  ${[NAMES.win64, NAMES.macosX64, NAMES.macosArm64][i]}`)
    .join('\n'));
  check(buildVars(VERSION, noLinux).VERSION === VERSION, 'linux/musl assets are not required');

  // -------------------------------------------------------------------------
  // 3. Scoop JSON
  // -------------------------------------------------------------------------
  const scoopText = rendered.find((r) => r.channel === 'scoop').content;
  let scoop = null;
  try {
    scoop = JSON.parse(scoopText);
    check(true, 'scoop manifest parses as JSON');
  } catch (e) {
    check(false, 'scoop manifest parses as JSON', e.message);
  }
  if (scoop) {
    const arch = scoop.architecture?.['64bit'];
    const expectUrl = `https://github.com/therain2020/sharkpipe/releases/download/${TAG}/${NAMES.win64}`;
    check(scoop.version === VERSION, 'scoop.version', `got ${scoop.version}`);
    check(typeof scoop.description === 'string' && scoop.description.length >= 3, 'scoop.description');
    check(scoop.homepage === 'https://github.com/therain2020/sharkpipe', 'scoop.homepage');
    check(scoop.license === 'MIT', 'scoop.license');
    check(arch?.url === expectUrl, 'scoop 64bit url', `got ${arch?.url}`);
    check(arch?.hash === FAKE[NAMES.win64], 'scoop 64bit hash');
    check(arch?.extract_dir === `sharkpipe-v${VERSION}-windows-x86_64`, 'scoop extract_dir', `got ${arch?.extract_dir}`);
    check(scoop.bin === 'sharkpipe.exe', 'scoop.bin');
    check(scoop.checkver?.github === 'https://github.com/therain2020/sharkpipe', 'scoop.checkver.github');
    const au = scoop.autoupdate?.architecture?.['64bit'];
    check(typeof au?.url === 'string' && au.url.includes('v$version'), 'scoop autoupdate url uses $version');
    check(au?.extract_dir === 'sharkpipe-v$version-windows-x86_64', 'scoop autoupdate extract_dir');
    check(typeof au?.hash?.url === 'string' && au.hash.url.includes('SHA256SUMS.txt'), 'scoop autoupdate hash url');
    check(typeof au?.hash?.regex === 'string' && au.hash.regex.includes('$sha256'), 'scoop autoupdate hash regex');
  }

  // -------------------------------------------------------------------------
  // 4. Winget YAML
  // -------------------------------------------------------------------------
  const yamlPaths = rendered.filter((r) => r.channel === 'winget').map((r) => r.path);
  check(yamlPaths.length === 3, 'three winget manifests rendered');
  const docs = parseYamlFiles(yamlPaths);

  const versionDoc = docs['therain2020.Sharkpipe.yaml'];
  check(versionDoc?.PackageIdentifier === 'therain2020.Sharkpipe', 'winget version PackageIdentifier');
  check(String(versionDoc?.PackageVersion) === VERSION, 'winget version PackageVersion');
  check(versionDoc?.DefaultLocale === 'en-US', 'winget version DefaultLocale');
  check(versionDoc?.ManifestType === 'version', 'winget version ManifestType');
  check(String(versionDoc?.ManifestVersion) === '1.12.0', 'winget version ManifestVersion 1.12.0');

  const instDoc = docs['therain2020.Sharkpipe.installer.yaml'];
  check(instDoc?.PackageIdentifier === 'therain2020.Sharkpipe', 'winget installer PackageIdentifier');
  check(String(instDoc?.PackageVersion) === VERSION, 'winget installer PackageVersion');
  check(String(instDoc?.ManifestVersion) === '1.12.0', 'winget installer ManifestVersion 1.12.0');
  check(instDoc?.ManifestType === 'installer', 'winget installer ManifestType');
  const installerType = instDoc?.InstallerType ?? instDoc?.Installers?.[0]?.InstallerType;
  check(installerType === 'zip', 'winget InstallerType zip', `got ${installerType}`);
  const nestedType = instDoc?.NestedInstallerType ?? instDoc?.Installers?.[0]?.NestedInstallerType;
  check(nestedType === 'portable', 'winget NestedInstallerType portable', `got ${nestedType}`);
  const nestedFiles = instDoc?.NestedInstallerFiles ?? instDoc?.Installers?.[0]?.NestedInstallerFiles;
  const nested0 = Array.isArray(nestedFiles) ? nestedFiles[0] : undefined;
  check(
    nested0?.RelativeFilePath === `sharkpipe-v${VERSION}-windows-x86_64/sharkpipe.exe`,
    'winget NestedInstallerFiles RelativeFilePath',
    `got ${nested0?.RelativeFilePath}`,
  );
  check(nested0?.PortableCommandAlias === 'sharkpipe', 'winget PortableCommandAlias');
  const inst0 = instDoc?.Installers?.[0];
  check(inst0?.Architecture === 'x64', 'winget installer Architecture x64');
  check(
    inst0?.InstallerUrl === `https://github.com/therain2020/sharkpipe/releases/download/${TAG}/${NAMES.win64}`,
    'winget InstallerUrl',
    `got ${inst0?.InstallerUrl}`,
  );
  check(
    String(inst0?.InstallerSha256).toLowerCase() === FAKE[NAMES.win64],
    'winget InstallerSha256',
    `got ${inst0?.InstallerSha256}`,
  );
  check(/^[A-Fa-f0-9]{64}$/.test(String(inst0?.InstallerSha256)), 'winget InstallerSha256 is 64 hex chars');

  const localeDoc = docs['therain2020.Sharkpipe.locale.en-US.yaml'];
  check(localeDoc?.PackageIdentifier === 'therain2020.Sharkpipe', 'winget locale PackageIdentifier');
  check(String(localeDoc?.PackageVersion) === VERSION, 'winget locale PackageVersion');
  check(localeDoc?.PackageLocale === 'en-US', 'winget locale PackageLocale');
  check(localeDoc?.ManifestType === 'defaultLocale', 'winget locale ManifestType');
  check(String(localeDoc?.ManifestVersion) === '1.12.0', 'winget locale ManifestVersion 1.12.0');
  check(typeof localeDoc?.Publisher === 'string' && localeDoc.Publisher === 'therain2020', 'winget locale Publisher');
  check(localeDoc?.PackageName === 'sharkpipe', 'winget locale PackageName');
  check(
    typeof localeDoc?.ShortDescription === 'string' &&
      localeDoc.ShortDescription.length >= 3 &&
      localeDoc.ShortDescription.length <= 256,
    'winget locale ShortDescription 3..256 chars',
  );
  check(localeDoc?.License === 'MIT', 'winget locale License');
  check(
    localeDoc?.LicenseUrl === 'https://github.com/therain2020/sharkpipe/blob/main/LICENSE',
    'winget locale LicenseUrl',
  );
  check(Array.isArray(localeDoc?.Tags) && localeDoc.Tags.length > 0 && localeDoc.Tags.length <= 16, 'winget locale Tags');
  check(localeDoc?.Moniker === 'sharkpipe', 'winget locale Moniker');

  // -------------------------------------------------------------------------
  // 5. Homebrew formula
  // -------------------------------------------------------------------------
  const brew = rendered.find((r) => r.channel === 'brew').content;
  check(/^class Sharkpipe < Formula$/m.test(brew), 'brew class Sharkpipe < Formula');
  check(/^\s*desc "AI-native[^"]{1,60}"$/m.test(brew), 'brew desc present and short');
  check(/^\s*homepage "https:\/\/github\.com\/therain2020\/sharkpipe"$/m.test(brew), 'brew homepage');
  check(/^\s*version "0\.6\.0"$/m.test(brew), 'brew version');
  check(/^\s*license "MIT"$/m.test(brew), 'brew license MIT');
  check(/^\s*on_macos do$/m.test(brew), 'brew on_macos block');
  check(/^\s*on_arm do$/m.test(brew), 'brew on_arm block');
  check(/^\s*on_intel do$/m.test(brew), 'brew on_intel block');
  check(
    brew.includes(`sharkpipe-v#{version}-macos-arm64.tar.gz"`) && brew.includes(`"${FAKE[NAMES.macosArm64]}"`),
    'brew arm64 url + sha256',
  );
  check(
    brew.includes(`sharkpipe-v#{version}-macos-x86_64.tar.gz"`) && brew.includes(`"${FAKE[NAMES.macosX64]}"`),
    'brew x86_64 url + sha256',
  );
  check(/^\s*bin\.install "sharkpipe"$/m.test(brew), 'brew bin.install "sharkpipe"');
  const rubyDepth = checkRubyBlocks(brew);
  check(rubyDepth === 0, 'brew formula blocks balanced (class/def/do vs end)', `final depth ${rubyDepth}`);

  // -------------------------------------------------------------------------
  // 6. Fail-loud behaviour
  // -------------------------------------------------------------------------
  expectThrow(
    () => buildVars(VERSION, parseSums(`${FAKE[NAMES.win64]}  ${NAMES.win64}\n`)),
    /missing required asset/,
    'generator throws when macos hashes are missing',
  );
  expectThrow(
    () => parseSums(`${FAKE[NAMES.win64]}  ${NAMES.win64}\nnot-a-checksum line\n`),
    /parse error/i,
    'parseSums throws on malformed line',
  );
  expectThrow(
    () => renderTemplate('{{NOPE}}', vars, 'test'),
    /unknown placeholder/,
    'renderTemplate throws on unknown placeholder',
  );
  expectThrow(
    () => normalizeVersion('latest'),
    /invalid version/,
    'normalizeVersion rejects non-semver',
  );
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

// ---------------------------------------------------------------------------
// 7. Repo-root server.json (MCP official registry)
// ---------------------------------------------------------------------------
const serverJsonPath = join(REPO_ROOT, 'server.json');
let server = null;
try {
  server = JSON.parse(readFileSync(serverJsonPath, 'utf8'));
  check(true, 'server.json parses as JSON');
} catch (e) {
  check(false, 'server.json parses as JSON', e.message);
}
if (server) {
  check(
    server.$schema === 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json',
    'server.json $schema is the current published schema (2025-12-11)',
    `got ${server.$schema}`,
  );
  check(
    typeof server.name === 'string' && /^[a-zA-Z0-9.-]+\/[a-zA-Z0-9._-]+$/.test(server.name),
    'server.json name is reverse-DNS with one slash',
  );
  check(server.name === 'io.github.therain2020/sharkpipe', 'server.json name matches GitHub namespace');
  check(
    typeof server.description === 'string' && server.description.length >= 1 && server.description.length <= 100,
    'server.json description 1..100 chars',
  );
  check(typeof server.title === 'string' && server.title.length >= 1 && server.title.length <= 100, 'server.json title');
  check(/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(server.version ?? ''), 'server.json version is a concrete semver');
  check(
    /^https:\/\//.test(server.websiteUrl ?? '') && server.websiteUrl === 'https://therain2020.github.io/sharkpipe/',
    'server.json websiteUrl',
  );
  check(server.repository?.url === 'https://github.com/therain2020/sharkpipe', 'server.json repository.url');
  check(server.repository?.source === 'github', 'server.json repository.source');
  check(Array.isArray(server.packages) && server.packages.length >= 1, 'server.json packages non-empty');
  const pkg = server.packages?.[0];
  check(pkg?.registryType === 'npm', 'server.json packages[0].registryType npm');
  check(pkg?.registryBaseUrl === 'https://registry.npmjs.org', 'server.json packages[0].registryBaseUrl');
  check(pkg?.identifier === '@sharkpipe/cli', 'server.json packages[0].identifier @sharkpipe/cli');
  check(pkg?.version === server.version, 'server.json package version matches server version');
  check(!/^\^|~|>=|latest|x$|\*/.test(pkg?.version ?? ''), 'server.json package version is not a range');
  check(pkg?.transport?.type === 'stdio', 'server.json packages[0].transport stdio');
  check(pkg?.runtimeHint === 'npx', 'server.json packages[0].runtimeHint npx');
  const pa = pkg?.packageArguments;
  check(
    Array.isArray(pa) &&
      pa.length === 1 &&
      pa[0].type === 'positional' &&
      pa[0].value === 'mcp' &&
      !('valueHint' in pa[0] && !pa[0].value),
    'server.json packages[0].packageArguments is a positional "mcp" arg',
  );

  // Informational: Cargo.toml version is bumped by the release milestone (M41).
  try {
    const cargo = readFileSync(join(REPO_ROOT, 'Cargo.toml'), 'utf8');
    const m = /^version\s*=\s*"([^"]+)"/m.exec(cargo);
    if (m && m[1] !== server.version) {
      process.stdout.write(`note: Cargo.toml workspace version is ${m[1]}, server.json is ${server.version} (bump Cargo.toml to match at release)\n`);
    }
  } catch {
    /* optional */
  }
}

// ---------------------------------------------------------------------------
// YAML parsing: PyYAML when available, otherwise a structural fallback
// ---------------------------------------------------------------------------
function parseYamlFiles(paths) {
  const py = `
import json, sys, yaml, os
out = {}
for p in sys.argv[1:]:
    with open(p, encoding='utf-8') as f:
        out[os.path.basename(p).replace('\\\\', '/')] = yaml.safe_load(f)
print(json.dumps(out))
`;
  let result = null;
  if (!process.env.SHARKPIPE_CHECK_NO_PYYAML) {
    const res = spawnSync('python', ['-c', py, ...paths], { encoding: 'utf8' });
    if (res.status === 0 && res.stdout) {
      try {
        result = JSON.parse(res.stdout);
        check(true, 'winget YAML parsed with PyYAML');
      } catch {
        result = null;
      }
    }
  }
  if (result) return result;

  check(true, 'PyYAML unavailable; using structural fallback parser');
  const out = {};
  for (const p of paths) {
    const text = readFileSync(p, 'utf8');
    const doc = parseSimpleYaml(text);
    out[basename(p)] = doc;
  }
  return out;
}

// Tiny indentation-aware parser covering the subset used by the winget manifests:
// nested maps (2-space indent), lists of scalars and lists of maps, quoted scalars.
function parseSimpleYaml(text) {
  const lines = text
    .split(/\r?\n/)
    .filter((l) => l.trim() !== '' && !l.trim().startsWith('#'));
  // Tabs are not allowed for YAML indentation.
  check(!lines.some((l) => /^\t/.test(l)), 'yaml has no tab indentation');
  let idx = 0;
  const scalar = (s) => {
    const t = s.trim();
    if (t === '') return null;
    if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
      return t.slice(1, -1);
    }
    if (/^(true|false)$/i.test(t)) return /^true$/i.test(t);
    if (/^-?\d+$/.test(t)) return Number(t);
    return t;
  };
  function parseBlock(indent) {
    // Choose map vs list by peeking at the next line.
    const first = lines[idx];
    if (first === undefined) return null;
    const leading = first.match(/^ */)[0].length;
    if (leading < indent) return null;
    if (first.trim().startsWith('- ')) {
      const arr = [];
      while (idx < lines.length) {
        const l = lines[idx];
        const ind = l.match(/^ */)[0].length;
        if (ind !== leading || !l.trim().startsWith('- ')) break;
        const rest = l.trim().slice(2);
        idx++;
        if (rest.includes(': ')) {
          const obj = {};
          const [k, ...v] = rest.split(':');
          obj[k.trim()] = scalar(v.join(':'));
          Object.assign(obj, parseNestedMap(leading + 2));
          arr.push(obj);
        } else {
          arr.push(scalar(rest));
        }
      }
      return arr;
    }
    return parseMap(leading);
  }
  function parseNestedMap(indent) {
    const obj = {};
    while (idx < lines.length) {
      const l = lines[idx];
      const ind = l.match(/^ */)[0].length;
      if (ind < indent || ind === 0 && indent > 0) break;
      if (ind !== indent) break;
      const trimmed = l.trim();
      if (trimmed.startsWith('- ')) break;
      const ci = trimmed.indexOf(':');
      if (ci === -1) break;
      const key = trimmed.slice(0, ci).trim();
      const val = trimmed.slice(ci + 1).trim();
      idx++;
      if (val === '') {
        const next = lines[idx];
        if (next && next.match(/^ */)[0].length > indent) {
          obj[key] = parseBlock(next.match(/^ */)[0].length);
        } else {
          obj[key] = null;
        }
      } else {
        obj[key] = scalar(val);
      }
    }
    return obj;
  }
  function parseMap(indent) {
    const obj = parseNestedMap(indent);
    return obj;
  }
  return parseBlock(0);
}

function checkRubyBlocks(text) {
  let depth = 0;
  for (const raw of text.split(/\r?\n/)) {
    const l = raw.trim();
    if (l === '' || l.startsWith('#')) continue;
    if (/^(class|module|def)\b/.test(l) || /\bdo$/.test(l)) depth++;
    else if (l === 'end') depth--;
  }
  return depth;
}

function expectThrow(fn, re, name) {
  try {
    fn();
    check(false, name, 'did not throw');
  } catch (e) {
    check(re.test(e.message), name, `unexpected message: ${e.message}`);
  }
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------
for (const p of passes) process.stdout.write(`PASS  ${p}\n`);
for (const f of failures) process.stdout.write(`FAIL  ${f}\n`);
process.stdout.write(`\ncheck-packaging: ${passes.length} passed, ${failures.length} failed\n`);
process.exitCode = failures.length === 0 ? 0 : 1;
