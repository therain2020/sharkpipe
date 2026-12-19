# @sharkpipe/cli

AI-native headless packet analyzer (`sharkpipe` CLI + MCP server) for
Wireshark/pcapng files. This package is a thin shim: it installs the prebuilt
`sharkpipe` binary for your platform through an optional dependency
(`@sharkpipe/win32-x64`, `@sharkpipe/linux-x64`, `@sharkpipe/darwin-x64`, or
`@sharkpipe/darwin-arm64`).

## Install

```bash
# one-off
npx @sharkpipe/cli summary capture.pcapng
npx @sharkpipe/cli mcp            # run the MCP stdio server

# globally
npm install -g @sharkpipe/cli
sharkpipe summary capture.pcapng
```

## Bins

- `sharkpipe` — the CLI (`summary`, `list`, `eval`, `inspect`, `tshark`, `live`, `mcp`, ...).
- `sharkpipe-mcp` — same as `sharkpipe mcp` (prepends the `mcp` subcommand).
- `cli` — alias of `sharkpipe`; npm's `npx` picks the bin matching the
  unscoped package name (`cli`) when a package ships several bins, which is
  what makes `npx @sharkpipe/cli <args>` work.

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

With a global install, use `"command": "sharkpipe", "args": ["mcp"]` (or the
`sharkpipe-mcp` bin). `sharkpipe mcp --print-config` prints a ready-to-paste
config block pointing at the installed binary.

## Missing platform package?

If you installed with `--no-optional` / `--omit=optional` (or the optional
dependency failed to download), the shim exits 1 and tells you which package
to install:

```bash
npm install @sharkpipe/win32-x64     # or linux-x64 / darwin-x64 / darwin-arm64
npm install @sharkpipe/cli --include=optional
```

Supported platforms: `win32-x64`, `linux-x64`, `darwin-x64`, `darwin-arm64`.
For anything else, build from source:
<https://github.com/therain2020/sharkpipe>.

## License

MIT
