# Registry implementation notes

Last reviewed 2026-12-02.

- NCLR checkout `e6a243d` has the iOS Files import in `ios/main_l1.m`. The prepared `.local/horizon/crates/horizon-mod-package/src/manifest.rs` and `manifest/wasm.rs` define API `0.2`, exact internal ID syntax, the ZIP package and the static shared-module contract. `std` is the Horizon runtime library. Structural validation and runtime/device compatibility have separate acceptance steps.
- `registry/mods/<id>/manifest.json` owns the stable project ID and exact Horizon ID. `versions/*.json` is append-only. Project-scoped or version-scoped revocations remain in the signed snapshot. Tests for immutable versions and rollback live in `tests/test_registry.py` and `tests/test_index.py`.
- A trusted PR workflow reads Git blobs and writes a separate check result. The production workflow verifies the previous signed snapshot, prepares only from protected main and stages the next immutable revision before replacing the root. The two transitions are exercised by `tests/test_publication.py`.
- Primary files come from tagged GitHub Releases. Built-in media comes from commit-pinned `NCLR-ModAssets/media/<sha256>.<ext>`. Trusted mirror prefixes are maintained in `policy/trusted-origins.json`.
