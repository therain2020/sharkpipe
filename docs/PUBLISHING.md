# Publishing checklist (v0.6.0)

Manual steps a maintainer runs around the automated workflows. Everything that
can run in CI already does; items marked **[credentials]** need your accounts.

| Channel | Automation | Manual step |
|---|---|---|
| GitHub Release assets + `SHA256SUMS.txt` | `release.yml` on tag `v*` | none |
| npm `@sharkpipe/cli` | `npm-publish.yml` on release published | **[credentials]** `NPM_TOKEN` secret + create `@sharkpipe` org |
| GitHub Pages (playground) | pages workflow on main | **[credentials]** enable Pages once |
| MCP registry (`server.json`) | `mcp-registry-publish.yml` on tag `v*` (GitHub OIDC, no secrets) | none (manual fallback below) |
| Scoop | none | **[credentials]** push bucket repo / PR |
| winget | none | **[credentials]** PR to `microsoft/winget-pkgs` |
| Homebrew tap | none | **[credentials]** push tap repo |

Templates for scoop / winget / brew live in `packaging/` and are rendered by
`tools/gen-packaging.mjs`; `server.json` at the repo root is the MCP registry
manifest (bump per release). Validate everything locally with
`node tools/check-packaging.mjs` (zero deps; uses PyYAML if present).

## 0. Pre-release (automated release)

1. Bump the version in `Cargo.toml` (workspace), `npm/` packages (incl.
   `mcpName` — see step 3), and `server.json` (`version` + `packages[0].version`).
2. Update `CHANGELOG.md`, commit, tag, push:
   ```powershell
   git tag v0.6.0
   git push origin v0.6.0
   ```
   `.github/workflows/release.yml` runs and publishes the GitHub Release with:
   - `sharkpipe-v0.6.0-windows-x86_64.zip` (top-level folder `sharkpipe-v0.6.0-windows-x86_64/` containing `sharkpipe.exe`, `LICENSE`, `README.md`, `SKILL.md`)
   - `sharkpipe-v0.6.0-linux-x86_64.tar.gz`, `sharkpipe-v0.6.0-linux-x86_64-musl.tar.gz` (experimental), `sharkpipe-v0.6.0-macos-x86_64.tar.gz`, `sharkpipe-v0.6.0-macos-arm64.tar.gz` (flat tarballs)
   - `SHA256SUMS.txt` (aggregated `<sha256>  <filename>`)
3. Wait for the Release workflow to go green and the release to appear:
   <https://github.com/therain2020/sharkpipe/releases/tag/v0.6.0>

## 1. Render package-manager manifests

Download `SHA256SUMS.txt` from the release page into a scratch folder (`.tmp/`
is gitignored), then:

```powershell
node tools/gen-packaging.mjs v0.6.0 .tmp\SHA256SUMS.txt .tmp\packaging
```

This writes `scoop/sharkpipe.json`, three `winget/*.yaml`, and
`brew/sharkpipe.rb` under `.tmp\packaging\` and prints where each goes. It
fails loudly if a required hash is missing (linux/musl archives are ignored —
no manifest references them). Use the rendered files in the steps below.

## 2. npm — `@sharkpipe/cli` **[credentials]**

One-time setup:
- Create the `@sharkpipe` org on <https://www.npmjs.com> (org name must be `sharkpipe`; account 2FA enabled).
- **Bootstrap the first publish** (Trusted Publishing requires the package to exist):
  create a **granular access token** with *Read and write (publish and stage)*
  on the `@sharkpipe` scope and **"Bypass two-factor authentication (2FA)"**
  enabled; add it as repository secret `NPM_TOKEN`:
  `gh secret set NPM_TOKEN --repo therain2020/sharkpipe`.
- **Migrate to Trusted Publishing (OIDC, recommended — no stored secret):**
  for each package (`@sharkpipe/cli`, `@sharkpipe/win32-x64`,
  `@sharkpipe/linux-x64`, `@sharkpipe/darwin-x64`, `@sharkpipe/darwin-arm64`)
  go to package **Settings → Publishing access → Trusted Publisher → Add →
  GitHub Actions**: owner `therain2020`, repository `sharkpipe`, workflow
  `npm-publish.yml` (interactive 2FA each time; an unused config is removed
  after 48 h without a publish — configure right before a release). Then
  delete the secret (`gh secret delete NPM_TOKEN --repo therain2020/sharkpipe`)
  and revoke the token on npmjs.com; the workflow automatically switches to
  OIDC (it has `id-token: write`) and attaches provenance. npm is deprecating
  bypass-2FA token publishing in January 2027.

Per release:
- `npm-publish.yml` runs on release published / tag push / manual dispatch
  (`gh workflow run npm-publish.yml -f tag=v0.6.0`), publishing via OIDC when
  `NPM_TOKEN` is absent and via the legacy token when it is set.
- The npm package's `package.json` must contain
  `"mcpName": "io.github.therain2020/sharkpipe"` — this is the ownership proof
  the MCP registry checks; it must match `server.json`'s `name` exactly.

Verify from a clean directory:
```powershell
npx @sharkpipe/cli summary demo.pcapng   # demo.pcapng is in the repo root
npx @sharkpipe/cli --version
```

## 3. GitHub Pages — playground **[credentials, one-time]**

- Repo → Settings → Pages → Source: **GitHub Actions** (once).
- The pages workflow deploys `site/` on main; wait for it, then open
  <https://therain2020.github.io/sharkpipe/> and confirm the playground loads
  and `server.json`'s `websiteUrl` resolves.

## 4. MCP registry — `server.json` (automated)

The official registry (preview) only hosts metadata. `mcp-registry-publish.yml`
publishes `server.json` on every tag push and on `workflow_dispatch`, using
GitHub Actions OIDC (`mcp-publisher login github-oidc`) — no secrets; the
registry grants the `io.github.therain2020/*` namespace from the OIDC token.
The workflow verifies `mcp-publisher` with cosign, waits for the npm version
named in `server.json` to be public, then runs `validate` → `publish
--skip-existing`.

1. Bump `server.json`: `version` and `packages[0].version` to the release
   version (commit and push to `main` so the manifest at HEAD matches the
   published package).
2. After the tag push (or manually via `gh workflow run mcp-registry-publish.yml`):
   <https://github.com/therain2020/sharkpipe/actions/workflows/mcp-registry-publish.yml>
3. Verify:
   <https://registry.modelcontextprotocol.io/v0/servers?search=io.github.therain2020%2Fsharkpipe>

Manual fallback (device-code flow, needs a browser — tokens live ~5 minutes,
publish immediately after login): `mcp-publisher login github && mcp-publisher
validate && mcp-publisher publish --skip-existing` from the repo root.

Schema pinned: `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`
(latest published as of 2026-12-19). Package entry: `registryType: "npm"`,
`identifier: "@sharkpipe/cli"`, `runtimeHint: "npx"`, stdio transport,
positional `packageArguments: [{ "type": "positional", "value": "mcp" }]`
(i.e. `npx @sharkpipe/cli mcp`).

## 5. Scoop **[credentials]**

- Create/fork the bucket repo `therain2020/scoop-sharkpipe` with layout
  `bucket/sharkpipe.json` (Scoop convention) and copy the rendered
  `.tmp\packaging\scoop\sharkpipe.json` there. Alternative: open a PR adding it
  to `ScoopInstaller/Extras` (use name `sharkpipe` there).
- The manifest includes `checkver.github` + `autoupdate` reading
  `SHA256SUMS.txt`, so future bumps are automatic.

Verify:
```powershell
scoop bucket add sharkpipe https://github.com/therain2020/scoop-sharkpipe
scoop install sharkpipe
sharkpipe summary demo.pcapng
```

## 6. winget **[credentials]**

Preferred (needs a GitHub PAT with `public_repo` and a fork of `winget-pkgs`):
```powershell
wingetcreate update therain2020.Sharkpipe `
  -u https://github.com/therain2020/sharkpipe/releases/download/v0.6.0/sharkpipe-v0.6.0-windows-x86_64.zip `
  -v 0.6.0 --submit
```
First submission of a new package: either `wingetcreate new` (point it at the
same zip URL) or copy the three rendered files from `.tmp\packaging\winget\`
into a fork at `manifests/t/therain2020/Sharkpipe/0.6.0/` and open a PR.

Manifests use winget schema **1.12.0** (`InstallerType: zip`,
`NestedInstallerType: portable`, `NestedInstallerFiles.RelativeFilePath:
sharkpipe-v0.6.0-windows-x86_64/sharkpipe.exe`, `PortableCommandAlias:
sharkpipe`).

Verify locally before submitting, then after merge:
```powershell
winget validate .tmp\packaging\winget
winget install therain2020.Sharkpipe
sharkpipe summary demo.pcapng
```

## 7. Homebrew tap **[credentials]**

Formula lives in a tap repo, not in this repo: create
`therain2020/homebrew-sharkpipe` (layout `Formula/sharkpipe.rb`), copy the
rendered `.tmp\packaging\brew\sharkpipe.rb` there, and push.

On macOS verify:
```bash
brew audit --strict --online therain2020/sharkpipe/sharkpipe
brew tap therain2020/sharkpipe
brew install sharkpipe
sharkpipe summary demo.pcapng
```
The formula gates on `on_macos` / `on_arm` / `on_intel` (macOS-only; Linux
users use the tarball or npm) and runs `sharkpipe --version` in `test do`.

## 8. Release-day verification summary

| Channel | Command |
|---|---|
| GitHub Release | `sha256sum -c SHA256SUMS.txt` in an empty dir after downloading assets |
| npm | `npx @sharkpipe/cli summary demo.pcapng` |
| Playground | open <https://therain2020.github.io/sharkpipe/> |
| MCP registry | `curl "https://registry.modelcontextprotocol.io/v0/servers?search=io.github.therain2020%2Fsharkpipe"` |
| Scoop | `scoop install sharkpipe` then `sharkpipe --version` |
| winget | `winget install therain2020.Sharkpipe` then `sharkpipe --version` |
| Homebrew | `brew audit --strict --online therain2020/sharkpipe/sharkpipe` then `brew install sharkpipe` |
