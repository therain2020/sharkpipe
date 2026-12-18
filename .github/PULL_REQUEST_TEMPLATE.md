## Summary

<!-- What does this PR change and why? Link related issues with "Fixes #NN". -->

## Type of change

- [ ] Bug fix
- [ ] New feature / protocol / field
- [ ] Refactor / performance
- [ ] Docs / tests / tooling

## Checklist

- [ ] `cargo test --workspace` passes locally
- [ ] `cargo build --release` succeeds
- [ ] New behavior is covered by a test
- [ ] Dissection invariants pass on new fixtures (tiling invariant preserved)
- [ ] Field names added to `crates/sharkpipe-core/src/catalog.rs` first (if any)
- [ ] MCP tool schema budget still ≤ 2800 chars (if MCP changed)
- [ ] Output remains deterministic (no timestamps, no hash-map order)
- [ ] Docs updated (`README.md`, `SKILL.md`, `inspect` topics) if the DSL / MCP
      surface / field catalog changed
- [ ] `CHANGELOG.md` updated under `[Unreleased]`

## Additional notes

<!-- Anything reviewers should know. -->
