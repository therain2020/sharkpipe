# sharkpipe playground site

Static single-page playground (no build step, no external assets). Deployed to
GitHub Pages by `.github/workflows/pages.yml`, which builds
`crates/sharkpipe-wasm` to `sharkpipe_wasm.wasm` and copies
`crates/sharkpipe-wasm/js/sharkpipe.mjs` + `demo.pcapng` next to these files.

Local preview: build the wasm into `target/wasm32-unknown-unknown/release/`,
then copy the three runtime files into `site/` and serve the folder over HTTP
(WebAssembly fetch needs `http://`, not `file://`):

```powershell
cargo build --release -p sharkpipe-wasm --target wasm32-unknown-unknown
Copy-Item target\wasm32-unknown-unknown\release\sharkpipe_wasm.wasm site\
Copy-Item crates\sharkpipe-wasm\js\sharkpipe.mjs site\
Copy-Item demo.pcapng site\
python -m http.server -d site 8000
```

Then open http://localhost:8000/ in a browser.
