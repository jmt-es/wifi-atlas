# Contributing to WiFi Atlas

Thanks for helping build an open, cross-platform Wi-Fi auditing workbench.

## Ground rules

1. **Authorized use only.** Every feature and example must keep the authorized-use boundary visible.
2. **No telemetry by default.** No network calls unless the user explicitly invokes a feature that needs them.
3. **Cross-platform by design.** Prefer abstractions and tests that run on macOS, Windows and Linux. Hardware-specific code goes behind a backend trait.
4. **Evidence over claims.** New detectors need packet fixtures or synthetic captures plus tests.
5. **Honest labelling.** Experimental modules and unsupported chipsets must be clearly marked.
6. **Small pull requests.** One concern per PR, with tests and a short description of hardware used.

## Development setup

Requirements:

- Rust stable (1.85+; CI tests stable and MSRV)
- On Linux: `libpcap`/`libusb` development packages when native capture lands
- Optional: `blood` 0.0.28+ for `bench/blood`

```sh
cargo fmt --package atlas-core --package atlas-radio --package atlas-cli -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --workspace --release
```

Or run the full loop:

```sh
./scripts/loop.sh
```

Windows contributors can run the same Cargo commands from PowerShell; CI mirrors them.

## Adding a tool feature

1. Add it to [`docs/MIGRATION.md`](docs/MIGRATION.md) with source tool, status, and target crate.
2. Create or extend domain types in `atlas-core`.
3. Keep hardware access in `atlas-radio` behind traits; add a simulated backend path.
4. Add packet fixtures under the relevant crate and unit tests.
5. Update `README.md` / `MISSION.md` status only when the test loop passes.

## Commit style

Use imperative subjects, e.g.:

- `core: parse RSN and WPS information elements`
- `radio: add simulated backend trait`
- `ci: add Windows and macOS matrix`

## Code of conduct

Be direct, kind and evidence-driven. See [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## License

By contributing you agree your work is licensed under MIT OR Apache-2.0.
