# npm distribution — `@sharkpipe/cli`

sharkpipe is published to the public npm registry as a thin main package,
`@sharkpipe/cli`, plus one platform package per supported OS/arch (the same
optional-dependency pattern esbuild/swc use):

| Package | Contents | `os` / `cpu` |
|---|---|---|
| `@sharkpipe/cli` | JS bin shims only (`bin/`), README, LICENSE | — (all platforms) |
| `@sharkpipe/win32-x64` | `binary/sharkpipe.exe` | `win32` / `x64` |
| `@sharkpipe/linux-x64` | `binary/sharkpipe` (static musl if present, else glibc) | `linux` / `x64` |
| `@sharkpipe/darwin-x64` | `binary/sharkpipe` | `darwin` / `x64` |
| `@sharkpipe/darwin-arm64` | `binary/sharkpipe` | `darwin` / `arm64` |

The main package has no postinstall script and zero runtime dependencies. Its
`optionalDependencies` pin the platform packages to the same version; npm only
installs the one matching the host `os`/`cpu`. `bin/sharkpipe.js` and
`bin/sharkpipe-mcp.js` (CommonJS, Node >= 18) resolve
`@sharkpipe/<platform>-<arch>/binary/sharkpipe(.exe)`, forward argv, inherit
stdio, and propagate the child's exit code (including `2` from CI gates) or
terminating signal.

## Install

```bash
# one-off
npx @sharkpipe/cli summary demo.pcapng
npx @sharkpipe/cli mcp                      # MCP stdio server

# globally
npm install -g @sharkpipe/cli
sharkpipe summary demo.pcapng
sharkpipe-mcp                               # same as `sharkpipe mcp`
```

Bins: `sharkpipe`, `sharkpipe-mcp` (prepends the `mcp` subcommand), and `cli`
(alias of `sharkpipe`). The `cli` alias exists because npm's `npx` picks the
bin matching the unscoped package name when a package ships several bins —
without it `npx @sharkpipe/cli ...` fails with "could not determine executable
to run" (multi-bin package). Keep the alias if the package keeps two real bins.

## MCP client configuration

```json
{
  "mcpServers": {
    "sharkpipe": {
      "command": "npx",
      "args": ["-y", "@sharkpipe/cli", "mcp"]
    }
  }
}
```

With a global install use `"command": "sharkpipe", "args": ["mcp"]` or
`"command": "sharkpipe-mcp"`. `sharkpipe mcp --print-config` prints a
ready-to-paste config block pointing at the installed binary. On Windows, if
your MCP client cannot spawn `.cmd` shims, point `command` at the `.exe` from
`--print-config` (or use `npx.cmd`).

## Missing platform package

If `--no-optional` / `--omit=optional` was used, or the optional dependency
failed to download, the shim exits `1` with an actionable message naming the
package and the fix:

```bash
npm install @sharkpipe/win32-x64     # or linux-x64 / darwin-x64 / darwin-arm64
npm install @sharkpipe/cli --include=optional
```

Unsupported platforms get a "no prebuilt binary for `<platform>-<arch>`"
message with a link to build from source.

## Publishing

`npm/` holds the templates, all with version `0.0.0`:

- `npm/cli/` — main package template (`package.json`, `bin/`, `README.md`)
- `npm/platforms/<os>-<arch>/package.json` — platform package templates
- `npm/scripts/stage.mjs` — staging tool (zero deps, Node >= 18)
- `npm/scripts/smoke.mjs` — local end-to-end smoke test

### Workflow: `.github/workflows/npm-publish.yml`

Triggers:

- `release: published` — manual release publish (note: releases created by the
  Release workflow with the default `GITHUB_TOKEN` do not emit events to other
  workflows);
- `push` of tags `v*` — waits (up to 60 min) for the Release workflow's assets
  to appear, then stages and publishes;
- `workflow_dispatch` with a `tag` input — manual retry, e.g.
  `gh workflow run npm-publish.yml -f tag=v0.6.0`.

Job steps (ubuntu-latest): resolve tag → check `NPM_TOKEN` (if the secret is
empty, print a notice and exit 0 so forks/tags without the secret don't fail)
→ checkout → setup-node (registry.npmjs.org) → ensure `unzip` → wait for and
download the release assets with `gh release download` → `stage.mjs` →
`npm publish` platform packages first, `@sharkpipe/cli` last. Publishing is
idempotent: `<name>@<version>` already present on npm (`npm view`) is skipped.

### Staging: `node npm/scripts/stage.mjs <version> <distDir> <outDir>`

`<version>` accepts `v0.6.0` or `0.6.0`. `<distDir>` is the downloaded release
asset set (`sharkpipe-v<tag>-windows-x86_64.zip`,
`sharkpipe-v<tag>-linux-x86_64.tar.gz`, optional
`sharkpipe-v<tag>-linux-x86_64-musl.tar.gz`,
`sharkpipe-v<tag>-macos-x86_64.tar.gz`, `sharkpipe-v<tag>-macos-arm64.tar.gz`,
`SHA256SUMS.txt`).

- Verifies every archive against `SHA256SUMS.txt`; missing required assets,
  malformed checksum lines, and hash mismatches fail loudly (exit 1).
- `linux-x64` prefers the experimental static musl tarball when present and
  falls back to the glibc tarball otherwise (an absent musl asset is skipped;
  a musl entry listed in `SHA256SUMS.txt` but missing from disk is an error).
- Extracts with `tar -xzf` for tarballs; for the Windows `.zip` it uses
  Windows' bsdtar (`tar -xf`) on win32 and `unzip` on non-Windows hosts (GNU
  tar cannot read zip). It handles the zip's top-level
  `sharkpipe-v<TAG>-windows-x86_64/` folder and the flat tarballs.
- Writes `outDir/{win32-x64,linux-x64,darwin-x64,darwin-arm64,cli}/` with the
  real version stamped into `package.json` and `optionalDependencies` (the
  templates stay at `0.0.0`), copies `LICENSE` from the archives (README from
  the templates) and marks Unix binaries executable.
- Prints the publish order: platform packages first, main package last.
- `--platform <os-arch>` (repeatable) stages only the given platform(s) and
  filters the main package's `optionalDependencies` to match — for local
  testing.

### Local smoke test: `node npm/scripts/smoke.mjs`

Repeatable end-to-end check (also usable in CI on a supported host):

```bash
cargo build -p sharkpipe-cli
node npm/scripts/smoke.mjs            # --binary <path> --version <ver> --demo <pcap> --keep
```

It builds a fake `dist` dir from a local build (real host archive + placeholder
archives for the other platforms, no musl asset), runs `stage.mjs`, checks the
staged packages and `npm pack` tarballs, installs the tarballs offline
(`npm install --offline ...`) into scratch consumers under `.tmp/`, and
asserts:

- `sharkpipe summary demo.pcapng` prints `101 frames` through both
  `node_modules/@sharkpipe/cli/bin/sharkpipe.js` and the generated
  `node_modules/.bin/sharkpipe` shim;
- `sharkpipe-mcp --print-config` prints the MCP config JSON pointing at the
  platform binary;
- `summary demo.pcapng --fail-on-severity info` exits `2` through the shims;
- installing only the main package (missing platform package) makes the shims
  exit `1` with the actionable missing-package message;
- corrupted/missing archives are rejected by `stage.mjs`;
- arg parsing of `stage.mjs` and the platform resolver (unit checks).

Scratch files live under `.tmp/` (gitignored) and are removed on success.

### One-time manual setup (publishing checklist)

Not automatable from the repo — track these in `docs/PUBLISHING.md`:

1. Create the `@sharkpipe` npm organization (npm account with 2FA).
2. Create an npm **granular access token** with read/write publish access to
   the `@sharkpipe` scope (enable "bypass 2FA" if the account enforces 2FA for
   automation).
3. Add it as the repository secret `NPM_TOKEN`:
   `gh secret set NPM_TOKEN --repo therain2020/sharkpipe`.
4. `@sharkpipe/cli`'s `package.json` carries
   `"mcpName": "io.github.therain2020/sharkpipe"` — the ownership proof the
   MCP registry checks against `server.json`.

## Version stamping

Templates keep `"version": "0.0.0"` (and `optionalDependencies` at `"0.0.0"`).
`stage.mjs` derives the version from the release tag (`v0.6.0` → `0.6.0`) and
stamps it into all five staged `package.json`s, so bumping the version is just
the tag.
