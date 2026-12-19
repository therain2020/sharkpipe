#!/usr/bin/env node
// Render the packaging templates under packaging/ for a release tag.
//
// Usage:
//   node tools/gen-packaging.mjs <version> <SHA256SUMS.txt> <outDir>
//
//   <version>         release version, with or without leading "v" (e.g. v0.6.0 or 0.6.0)
//   <SHA256SUMS.txt>  aggregated checksum file published on the GitHub Release
//   <outDir>          output directory (e.g. .tmp/packaging, which is gitignored)
//
// Renders:
//   <outDir>/scoop/sharkpipe.json
//   <outDir>/winget/therain2020.Sharkpipe.yaml
//   <outDir>/winget/therain2020.Sharkpipe.installer.yaml
//   <outDir>/winget/therain2020.Sharkpipe.locale.en-US.yaml
//   <outDir>/brew/sharkpipe.rb
//
// Zero dependencies (Node built-ins only). Fails loudly if a needed hash is
// missing or a placeholder is left unsubstituted. The linux/musl archives are
// intentionally ignored: no package-manager manifest references them.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const PACKAGING_DIR = join(REPO_ROOT, 'packaging');
export const RELEASE_REPO = 'therain2020/sharkpipe';

const PLACEHOLDER_RE = /\{\{([A-Z0-9_]+)\}\}/g;
const ANY_PLACEHOLDER_RE = /\{\{[^}]*\}\}/;

/** Accepts "v0.6.0" or "0.6.0" (prerelease suffix allowed); returns "0.6.0". */
export function normalizeVersion(input) {
  const raw = String(input ?? '').trim();
  const version = raw.startsWith('v') || raw.startsWith('V') ? raw.slice(1) : raw;
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`invalid version "${raw}": expected <major>.<minor>.<patch> with optional "v" prefix`);
  }
  return version;
}

/** Release tag as it appears in asset names: v<TAG> (e.g. "v0.6.0"). */
export function releaseTag(version) {
  return `v${version}`;
}

/**
 * Parses an aggregated SHA256SUMS.txt ("<sha256>  <filename>" per line, also
 * tolerating sha256sum's binary-mode "*filename" prefix) into Map<filename, sha256>.
 */
export function parseSums(text) {
  const sums = new Map();
  const lines = String(text).split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line === '' || line.startsWith('#')) continue;
    const m = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (!m) {
      throw new Error(`SHA256SUMS parse error on line ${i + 1}: ${line}`);
    }
    const file = m[2].trim();
    if (sums.has(file)) {
      throw new Error(`SHA256SUMS has duplicate entry for ${file}`);
    }
    sums.set(file, m[1].toLowerCase());
  }
  if (sums.size === 0) {
    throw new Error('SHA256SUMS is empty');
  }
  return sums;
}

/** Asset filenames produced by .github/workflows/release.yml for a release tag. */
export function assetNames(tag) {
  return {
    win64: `sharkpipe-${tag}-windows-x86_64.zip`,
    macosX64: `sharkpipe-${tag}-macos-x86_64.tar.gz`,
    macosArm64: `sharkpipe-${tag}-macos-arm64.tar.gz`,
  };
}

/** Builds the placeholder -> value map, throwing if any required hash is missing. */
export function buildVars(versionInput, sums) {
  const version = normalizeVersion(versionInput);
  const tag = releaseTag(version);
  const names = assetNames(tag);
  const missing = [];
  const get = (name) => {
    const hash = sums.get(name);
    if (!hash) {
      missing.push(name);
      return '';
    }
    return hash;
  };
  const vars = {
    VERSION: version,
    SHA256_WIN64: get(names.win64),
    SHA256_MACOS_X86_64: get(names.macosX64),
    SHA256_MACOS_ARM64: get(names.macosArm64),
  };
  if (missing.length > 0) {
    const available = [...sums.keys()].sort().join(', ') || '(none)';
    throw new Error(
      `SHA256SUMS is missing required asset(s) for tag ${tag}: ${missing.join(', ')}\n` +
        `available entries: ${available}\n` +
        `hint: asset names must be sharkpipe-${tag}-<os>-<arch>.(zip|tar.gz) as produced by release.yml`,
    );
  }
  return vars;
}

/** Renders one template, failing on unknown or unsubstituted placeholders. */
export function renderTemplate(template, vars, label = 'template') {
  const out = template.replace(PLACEHOLDER_RE, (whole, key) => {
    if (!Object.prototype.hasOwnProperty.call(vars, key)) {
      throw new Error(`${label}: unknown placeholder ${whole}`);
    }
    return vars[key];
  });
  const leftover = ANY_PLACEHOLDER_RE.exec(out);
  if (leftover) {
    throw new Error(`${label}: unsubstituted placeholder ${leftover[0]} in output`);
  }
  return out;
}

/** Template path (relative to packaging/) -> output path (relative to outDir). */
export const TEMPLATES = [
  { channel: 'scoop', template: 'scoop/sharkpipe.json', output: 'scoop/sharkpipe.json' },
  { channel: 'winget', template: 'winget/therain2020.Sharkpipe.yaml', output: 'winget/therain2020.Sharkpipe.yaml' },
  {
    channel: 'winget',
    template: 'winget/therain2020.Sharkpipe.installer.yaml',
    output: 'winget/therain2020.Sharkpipe.installer.yaml',
  },
  {
    channel: 'winget',
    template: 'winget/therain2020.Sharkpipe.locale.en-US.yaml',
    output: 'winget/therain2020.Sharkpipe.locale.en-US.yaml',
  },
  { channel: 'brew', template: 'brew/sharkpipe.rb', output: 'brew/sharkpipe.rb' },
];

/**
 * Renders every template for (version, sums) into outDir.
 * Returns [{ channel, template, output, path, content }].
 */
export function renderAll(versionInput, sums, outDir, packagingDir = PACKAGING_DIR) {
  const vars = buildVars(versionInput, sums);
  const results = [];
  for (const entry of TEMPLATES) {
    const templatePath = join(packagingDir, entry.template);
    const template = readFileSync(templatePath, 'utf8').replace(/\r\n/g, '\n');
    const content = renderTemplate(template, vars, entry.template);
    const outputPath = join(outDir, entry.output);
    mkdirSync(dirname(outputPath), { recursive: true });
    writeFileSync(outputPath, content, 'utf8');
    results.push({ ...entry, path: outputPath, content });
  }
  return results;
}

function printInstructions(results, version) {
  const byChannel = (c) => results.filter((r) => r.channel === c).map((r) => r.path);
  const lines = [
    `Rendered packaging manifests for sharkpipe ${version}:`,
    ...results.map((r) => `  ${r.path}`),
    '',
    'Where to submit each channel:',
    `  scoop  -> copy ${byChannel('scoop')[0]}`,
    '            to bucket/sharkpipe.json in the bucket repo therain2020/scoop-sharkpipe',
    '            (or open a PR adding it to ScoopInstaller/Extras).',
    '            Verify: scoop bucket add sharkpipe https://github.com/therain2020/scoop-sharkpipe',
    '                    scoop install sharkpipe',
    '  winget -> copy the 3 files under outDir/winget/ to a fork of microsoft/winget-pkgs at',
    `            manifests/t/therain2020/Sharkpipe/${version}/ and open a PR`,
    '            (or run: wingetcreate update therain2020.Sharkpipe -u <installer url> -v ' + version + ' --submit).',
    '            Verify: winget validate <dir>; then winget install therain2020.Sharkpipe',
    `  brew   -> copy ${byChannel('brew')[0]}`,
    '            to Formula/sharkpipe.rb in https://github.com/therain2020/homebrew-sharkpipe and push.',
    '            Verify: brew audit --strict --online therain2020/sharkpipe/sharkpipe',
    '                    brew tap therain2020/sharkpipe && brew install sharkpipe',
  ];
  process.stdout.write(lines.join('\n') + '\n');
}

function main(argv) {
  if (argv.length !== 3) {
    process.stderr.write(
      'usage: node tools/gen-packaging.mjs <version> <SHA256SUMS.txt> <outDir>\n' +
        'example: node tools/gen-packaging.mjs v0.6.0 SHA256SUMS.txt .tmp/packaging\n',
    );
    return 2;
  }
  const [versionArg, sumsPath, outDir] = argv;
  try {
    const version = normalizeVersion(versionArg);
    let sumsText;
    try {
      sumsText = readFileSync(sumsPath, 'utf8');
    } catch (e) {
      throw new Error(`cannot read SHA256SUMS file ${sumsPath}: ${e.message}`);
    }
    const sums = parseSums(sumsText);
    const results = renderAll(version, sums, resolve(outDir));
    printInstructions(results, version);
    return 0;
  } catch (e) {
    process.stderr.write(`gen-packaging: error: ${e.message}\n`);
    return 1;
  }
}

const invokedDirectly =
  process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (invokedDirectly) {
  process.exitCode = main(process.argv.slice(2));
}
