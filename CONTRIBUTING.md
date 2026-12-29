# Contributing to DockShift

DockShift is a release candidate. Keep changes small, reproducible and isolated from real service deployments.

## Development

- Use Rust 1.82 or newer for development; the quality and official packaging toolchain is pinned to 1.87.0. For the publication helper use Python 3.11 or newer.
- Run `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo test --locked --all-targets`.
- Run `python3 scripts/prepublication.py check --require-git` and `python3 tests/ci/prepublication.py`.
- Exercise the real CLI/TUI and, for migration changes, the two disposable Docker/SSH-host fixture in CI. Never run the privileged fixture against shared or production engines.
- Use only synthetic projects, test keys and reserved example addresses/domains. Never attach a real project archive, database, `.env`, SSH key, recovery journal, backup, or unredacted screenshot.

## License and changes to dependencies

Original contributions to this project are made under the [MIT License](LICENSE). Only contribute material you have the right to submit under that license. Identify separately licensed third-party material, preserve its required notices, and update the audited dependency/runtime inventory whenever the lockfile, enabled features, packaging target or pinned toolchain changes. See [the prepublication checklist](docs/prepublication-checklist.md).

Keep commits scoped, describe the tests actually executed and use a GitHub noreply address for public-ready commit metadata. Do not present a skipped CI check or a successful dry-run as completed migration acceptance.

Report suspected vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
