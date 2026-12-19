'use strict';

// Shared resolver for the @sharkpipe/cli bin shims.
//
// Zero dependencies, plain CommonJS, Node >= 18. The shims are tiny wrappers
// around the platform-specific binary shipped by one of the optional
// dependencies:
//
//   @sharkpipe/win32-x64    (binary/sharkpipe.exe)
//   @sharkpipe/linux-x64    (binary/sharkpipe)
//   @sharkpipe/darwin-x64   (binary/sharkpipe)
//   @sharkpipe/darwin-arm64 (binary/sharkpipe)

const path = require('path');
const fs = require('fs');
const os = require('os');
const { spawnSync } = require('child_process');

// platform -> arch -> package name suffix (esbuild-style optional deps).
const PLATFORMS = {
  win32: { x64: 'win32-x64' },
  linux: { x64: 'linux-x64' },
  darwin: { x64: 'darwin-x64', arm64: 'darwin-arm64' },
};

function platformPackageName(platform, arch) {
  const table = Object.prototype.hasOwnProperty.call(PLATFORMS, platform)
    ? PLATFORMS[platform]
    : null;
  if (!table || !Object.prototype.hasOwnProperty.call(table, arch)) return null;
  return '@sharkpipe/' + table[arch];
}

function supportedPlatforms() {
  const out = [];
  for (const platform of Object.keys(PLATFORMS)) {
    for (const arch of Object.keys(PLATFORMS[platform])) {
      out.push(platform + '-' + arch);
    }
  }
  return out;
}

function binaryName(platform) {
  return platform === 'win32' ? 'sharkpipe.exe' : 'sharkpipe';
}

function missingPlatformMessage(platform, arch) {
  const pkg = platformPackageName(platform, arch);
  const supported = supportedPlatforms().join(', ');
  if (!pkg) {
    return [
      'sharkpipe: no prebuilt binary for ' + platform + '-' + arch + '.',
      'Supported platforms: ' + supported + '.',
      'Build from source instead: https://github.com/therain2020/sharkpipe',
    ].join('\n');
  }
  return [
    'sharkpipe: the platform package ' + pkg + ' is not installed.',
    'It is normally installed automatically as an optional dependency of @sharkpipe/cli,',
    'but optional dependencies are skipped when you install with --no-optional / --omit=optional',
    'or when the package could not be fetched for this platform.',
    'Fix it with one of:',
    '    npm install ' + pkg + '                          # install the platform package explicitly',
    '    npm install @sharkpipe/cli --include=optional    # reinstall with optional deps enabled',
  ].join('\n');
}

// Resolve the platform binary next to this package. `paths` defaults to this
// bin/ directory so node_modules lookup walks up from @sharkpipe/cli/bin.
function resolveBinary(platform, arch, paths) {
  const pkg = platformPackageName(platform, arch);
  if (!pkg) {
    return { error: missingPlatformMessage(platform, arch) };
  }
  let pkgJsonPath;
  try {
    // Platform packages intentionally have no "exports" field, so their
    // package.json is always resolvable.
    pkgJsonPath = require.resolve(pkg + '/package.json', {
      paths: paths || [__dirname],
    });
  } catch (_err) {
    return { error: missingPlatformMessage(platform, arch) };
  }
  const binPath = path.join(path.dirname(pkgJsonPath), 'binary', binaryName(platform));
  if (!fs.existsSync(binPath)) {
    return {
      error: [
        'sharkpipe: package ' + pkg + ' is installed but its binary is missing:',
        '    ' + binPath,
        'Reinstall it: npm install ' + pkg,
      ].join('\n'),
    };
  }
  return { pkg: pkg, binPath: binPath };
}

function exitCodeForSignal(signal) {
  const signals = (os.constants && os.constants.signals) || {};
  const num = signals[signal];
  return typeof num === 'number' ? 128 + num : 1;
}

// Spawn the platform binary with `extraArgs` prepended to the shim's argv and
// mirror its exit code / terminating signal. Used as `run([])` by the
// `sharkpipe` bin and `run(['mcp'])` by the `sharkpipe-mcp` bin.
function run(extraArgs) {
  const resolved = resolveBinary(process.platform, process.arch);
  if (resolved.error) {
    process.stderr.write(resolved.error + '\n');
    process.exit(1);
  }
  const args = extraArgs.concat(process.argv.slice(2));
  const result = spawnSync(resolved.binPath, args, { stdio: 'inherit' });
  if (result.error) {
    process.stderr.write(
      'sharkpipe: failed to execute ' + resolved.binPath + ': ' + result.error.message + '\n'
    );
    process.exit(1);
  }
  if (result.signal) {
    // The child was killed by a signal (e.g. Ctrl-C): report it the way a
    // shell would (128 + signal number).
    process.exit(exitCodeForSignal(result.signal));
  }
  process.exit(typeof result.status === 'number' ? result.status : 1);
}

module.exports = {
  PLATFORMS: PLATFORMS,
  platformPackageName: platformPackageName,
  supportedPlatforms: supportedPlatforms,
  binaryName: binaryName,
  missingPlatformMessage: missingPlatformMessage,
  resolveBinary: resolveBinary,
  exitCodeForSignal: exitCodeForSignal,
  run: run,
};
