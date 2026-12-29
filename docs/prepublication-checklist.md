# Prepublication checklist

This is a release-candidate preparation and verification checklist, not a claim that DockShift is stable or a command to publish anything.

## Source and confidentiality

1. Confirm the exact repository and candidate revision; keep production state outside the checkout. Use a private `XDG_STATE_HOME`, `XDG_DATA_HOME`, and `XDG_CONFIG_HOME`. For disposable local tests, `.dockshift-state/`, `.dockshift-data/`, `.dockshift-config/`, `.dockshift-backups/`, and `.dockshift-reports/` are ignored. Arbitrary custom paths still need review; ignore patterns do not remove previously committed data.
2. Run `python3 scripts/prepublication.py check --require-git` and `python3 tests/ci/prepublication.py`. The check fails for tracked operational/private paths, an incomplete or modified license bundle, or a stale lockfile. It examines path names, not real secrets.
3. Review all reachable branches, tags, pull-request refs and history with a redacting secret scanner. CI runs its checksum-pinned Gitleaks source/history scan and noreply commit metadata check. Review PR/issue text, screenshots, available logs, retained Actions artifacts, caches, environments and repository settings separately. Do not disclose raw findings; rotate any actual exposed credential before considering publication.
4. Review the audience and ownership. Making a repository public can expose history, logs and downloadable artifacts; returning it to private cannot recall copies or public forks. A visibility change, deleting historical artifacts, creating a tag or publishing a GitHub Release requires the repository owner's deliberate authorization.

## License and dependency renewal

The source [MIT license](../LICENSE) applies to DockShift's original material. [Third-party notices](../THIRD_PARTY_NOTICES.md) and [the manifest](../licenses/manifest.json) record the exact locked registry versions, upstream archive checksums, license selections, attribution files, and release target/feature graphs. The bundle conservatively includes all packages in the current lock, even platform-specific or optional packages not used in the five audited build graphs.

For an update:

- Run `cargo fetch --locked` with the reviewed lockfile. Verify the SHA-256 of every affected `.crate` archive against its lock entry; collect the corresponding exact license/NOTICE/attribution files. If an archive omits a notice, obtain it from the official upstream source at the matching revision and record that provenance. Preserve all required texts; do not infer a missing copyright holder.
- Review declared SPDX expressions and select an allowed alternative where the upstream license provides one. Preserve conjunctive obligations (such as Unicode notices) and native runtime notices. A new component or license requires review. Do not automatically grant a different license to third-party material.
- Recompute the `cargo tree --locked --target TARGET --edges normal,build --prefix none --no-dedupe --format '{p}|{f}'` graphs with official Rust 1.87.0 for the two Linux musl targets, two macOS targets, and Linux GNU CI. Record the union of actually enabled features for each package/target and update the manifest on a review branch. Review a new toolchain's official Rust standard-library copyright notices and native startup/runtime licenses before changing the pinned build version.
- Update the manifest's project version, Cargo.lock SHA-256 and notice-file hashes together with the notice index. Check each declared target graph again; do not edit digests to suppress a discrepancy.

## Build and package verification

Run the quality/MSRV checks and all real Docker/SSH fixture scenarios. Independently validate the exact project's real-VPS acceptance checklist before declaring a stable release. A stopped or unavailable CI job is not a pass; a preflight or synthetic fixture is not production acceptance.

Official packaging uses Rust 1.87.0 and Python 3.11+:

```sh
cargo +1.87.0 build --release --locked --target x86_64-unknown-linux-musl
rustup run 1.87.0 python3 scripts/prepublication.py package \
  --target x86_64-unknown-linux-musl \
  --binary target/x86_64-unknown-linux-musl/release/dockshift \
  --output .
sha256sum -c dockshift-x86_64-unknown-linux-musl.sha256
tar -tzf dockshift-x86_64-unknown-linux-musl.tar.gz
```

The packaging helper includes only the named executable, project MIT license, notice index and exact verified notice files. It checks the package graph, binary architecture and static ELF requirement, archive contents and SHA-256, never copies XDG state or a backup, and refuses to overwrite an existing archive. The CI debug artifact receives the same notice bundle; terminal screenshots are synthetic and carry the project license.

Only licensed CI archives are permitted in this public repository. Historical artifacts from other repositories are not part of this source distribution. For any future import or publication, inventory previous binary artifacts and explicitly choose a compliant disposition; never silently delete or replace historical downloads.

No part of these commands changes visibility, creates a tag, publishes a release, connects to a real VPS, or migrates a real project.
