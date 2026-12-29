# DockShift

DockShift is a Rust CLI and interactive terminal application for moving **one selected Docker Compose project** between two Linux servers you administer. It uses existing OpenSSH credentials and Compose v2; there is no remote agent, inventory server, or cloud account.

**Status: 1.0.0-rc.8, public source release candidate (not a stable release).** The project repository is [DockerShift](https://github.com/pvtarget-glitch/DockerShift); the product name and CLI remain DockShift and `dockshift`. A previous release candidate completed an application transfer on two VPS; the new port-remapping and automatic Nginx/TLS path in rc.8 still requires separate field acceptance. Rehearse on disposable copies and take an independent, tested backup. Do not run against production until you have validated your exact images, database topology, privileges, ownership requirements, and rollback procedure.

**Default: Express.** Choose the two SSH hosts, select one project, read the automatically prepared plan, then press **M** once to authorize downtime. Enter alone never starts a move. No backup checklist or shell commands in the supported path. Press **a** for the full guided workflow. Express moves the application and its data. It can remap eligible conflicting loopback host ports and prepare a narrow conventional Nginx site with its selected certificate; **DNS stays manual**.

Express retains tested snapshots on the operator computer (including secrets; protect the disk). It accepts plain project data and a narrow database subset: official single-instance PostgreSQL 16 (one application database/role) and/or Redis 7, standalone RDB. Other recognized DB engines stay available in Advanced. Never run two instances of the same bot or allow unfenced external writers during cutover.

[Первый перенос: инструкция на русском](docs/quickstart.ru.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## License and distribution

DockShift's original code and documentation are licensed under the [MIT License](LICENSE). Dependencies and linked runtime components retain their own license terms and attributions. The [third-party notice index](THIRD_PARTY_NOTICES.md) and [verified notice manifest](licenses/manifest.json) accompany the source and every official binary archive. Official packages use Rust 1.87.0 and cover Linux musl x86_64/aarch64 and macOS x86_64/aarch64; builds using a different toolchain need their own runtime-license review. See the [prepublication checklist](docs/prepublication-checklist.md) for reproducible checks and the release boundary.


## Express port conflicts and conventional web sites (rc.8)

- Before M, a read-only inventory includes both Linux listening sockets and Docker's actual published bindings (even when Docker's userland proxy is disabled). A conflicting **static, explicit loopback** published port can get a deterministic free high host number. The container port, bind address, protocol, exposure, and other service port declarations do not change. Public/wildcard and dynamic/range/complex conflicts require Advanced. A visible direct client also blocks remap; absence of an active socket cannot prove there are no scheduled/direct clients, so **only confirm M if all users of the old port are accounted for**.
- A generated per-operation `.dockshift-ports-<operation>.yaml` remains in the destination project. It uses Compose's `!override` (target must support it); include it in every subsequent explicit `docker compose -f ... -f .dockshift-ports-<operation>.yaml ...` invocation, plus the original project manifests. The original source manifests are not edited. Before source downtime and again after copy, the full resolved Compose model is compared with only the confirmed host-port number allowed to differ. Actual target Docker bindings are checked too.
- Express automatically prepares a web site only when source Nginx has **one literal DNS hostname**, a single `http://127.0.0.1:PORT` upstream at `location /`, conventional HTTPS on IPv4 TCP 443 plus a dedicated HTTP redirect on 80, and a trusted, valid single-SAN Certbot certificate for exactly that hostname. Source and target have to pass read-only discovery. Target already needs root SSH, Nginx with standard HTTP `/etc/nginx/conf.d/*.conf` inclusion, a running normal master, curl/OpenSSL/Python 3, and no conflicting domain, wildcard/regex routing, stream/SNI/PROXY protocol or unrelated process on 80/443. Custom directives, multi-SAN/wildcard, external proxies, direct consumers, IPv6/CDN/NAT cutover complexity and ambiguous routing use Advanced. Public shared Nginx 443 is **not** a Compose host port.
- The selected certificate/key are validated for matching key, exact SAN, trusted chain and at least seven days remaining; the certificate pair travels through private SSH staging **only for that site**, not in the local application backup or logs. DockShift creates an exclusive own `/etc/nginx/conf.d/dockshift-<operation>.conf`, a root-private `/etc/nginx/dockshift-<operation>/` certificate directory and an HTTP-01 webroot. It never copies entire proxy configs, edits existing sites or opens firewalls. It validates with `nginx -t`, reloads gracefully, then actively verifies expected SAN/chain/fingerprint and HTTP status against the confirmed target address with DNS bypass (no insecure TLS flag). Failed installation removes only receipt-owned infrastructure files; after app startup, source stays stopped and target data stays retained.
- Once business data is verified **manually**, change DNS yourself. Run `dockshift web-finish <operation>` for read-only public DNS/HTTPS and renewal readiness. If the hostname resolves exclusively to the confirmed direct public target IPv4, public HTTPS works, and an existing standard Certbot production account, unmodified standard renewal service without global hooks, publicly accessible HTTP-01 path and enabled/active `certbot.timer` are available, `dockshift web-finish <operation> --yes` requests only a new dedicated HTTP-01 webroot lineage, checks its SAN/chain/key, performs a scoped renewal dry-run, and installs the new lineage paths only in this operation's vhost. Its lineage-specific deploy hook validates and reloads Nginx on renewal. No global renew, account registration flags, directory hooks, DNS edits, or unrelated config edits. If it cannot safely complete, retain the temporary validated certificate, use Advanced/manual renewal before expiry, and inspect any operation-owned lineage; never retry an ambiguous issuance automatically.
- If no supported proxy is found, Express is application-only. No match is not proof of no web traffic; choose Advanced for any infrastructure that cannot be positively identified. The actual internet CA issuance and DNS switching are not exercised by synthetic CI.

Equivalent Express CLI (read-only by default):
```sh
dockshift migrate --from old-node --to new-node --project guild --express --dry-run
dockshift migrate --from old-node --to new-node --project guild --express --yes
```

Only `--yes` or uppercase M permits downtime. The separate post-DNS certificate stage is also read-only without `--yes`.

## Terminal captures

The historical rc.6 screens below were captured from the actual default TUI on two disposable Docker/SSH hosts (Compose 2.32.1 → 5.8.1). The small sample application used protected Redis 7, PostgreSQL 16, an application volume and a bind mount. In this example the whole selection takes seven normal keypresses, with only uppercase M authorizing downtime. The run lasted 37 seconds including test inputs; this is **not** a production downtime estimate.

![Express: review the copy, backup and outage before pressing M](docs/screenshots/06-express.svg)
![Express: application transfer complete, independent backup retained, DNS and TLS not changed](docs/screenshots/07-express-result.svg)

### Earlier guided workflow

These SVGs are historical 0.3.0 captures; rc.3 includes an operator-guided cutover; rc.2 updates host selection as described below. They are re-rendered from the exact cells of a real terminal session in the disposable two-host CI fixture, using synthetic data. Each candidate CI run additionally produces a fresh set of captures. They are not generated concept mockups.

![Choosing source and target SSH profiles](docs/screenshots/01-hosts.svg)
![Detailed dry-run plan in DockShift](docs/screenshots/03-plan.svg)
![Verified migration report](docs/screenshots/05-summary.svg)

Also see the [project discovery screen](docs/screenshots/02-projects.svg) and [live migration progress](docs/screenshots/04-progress.svg).

## Build and preview

```sh
cargo build --release --locked
target/release/dockshift hosts
target/release/dockshift inspect --host old-node
target/release/dockshift migrate --from old-node --to new-node --project guild \
  --destination /srv/guild --mode cold --dry-run
```

Local requirements: Linux or macOS, Rust 1.82+ (building; official packaging uses Rust 1.87.0 and Python 3.11+), `ssh`, `df` and `tar` for Express, a terminal for the TUI. Define literal aliases in `~/.ssh/config` and independently verify and enroll **both host keys** before using the tool. OpenSSH handles `User`, `Port`, `IdentityFile`, `ProxyJump`, and ssh-agent. No passwords, keys or secret options are saved by DockShift. It never uses agent forwarding. Target parents must already exist and permit writes.

Each SSH host must operate its own local Docker engine over a Unix socket, not a redirected TCP/SSH Docker context. The two remote hosts need Linux with Python 3, GNU coreutils, GNU tar/gzip, bash, awk, find, sha256sum, flock (util-linux), ss, Docker Engine and Compose v2 with `config --no-path-resolution`; `du` inside mounted-data containers is needed for conservative sizing. SSH accounts must already be authorized for Docker (this is **root-equivalent**), project files and their own destination. Use trusted Compose manifests/images only. Each host may need registry access to pull images; there is no image export/import or build cache migration. Independent external writers, jobs, monitoring that auto-starts stopped containers, and deployment pipelines must be paused first.

## Named server profiles and previews

Keep SSH credentials in OpenSSH. DockShift profiles store only an alias, optional friendly label and default target root locally in `$XDG_CONFIG_HOME/dockshift/profiles.json` (default `~/.config`, private file).

```sh
dockshift profiles add old --host old-node --label "Source"
dockshift profiles add new --host new-node --label "Destination" --root /srv
dockshift profiles list
dockshift inspect --host profile:old
dockshift migrate --from profile:old --to profile:new --project guild --bandwidth-mib 20
```

Profiles appear alongside SSH aliases in the TUI; p saves a selected host under a new local profile, and D twice removes a selected profile. Explicit `--replace` updates a profile, and `profiles remove NAME` removes its local entry only. Profile changes do not alter any SSH config, remote service, credentials, or existing migration journal. Set actual keys/ports/ProxyJump using OpenSSH.

The preview shows the resolved services and databases, app vs DB volumes, raw DB bind exclusions, matched proxy domains, published ports and free space on both hosts. Choose `--bandwidth-mib` (default 10) or +/- in the Plan screen; use PgUp/PgDn to scroll details. Transfer duration is a configurable **uncompressed storage-size model**, not a measured ETA or predicted downtime. Compressed logical dumps may differ substantially from disk size; pulls, DB initialization, restore, verification, contention and external writer fencing are excluded. Hot mode accounts for a warm copy and the final data.

## Start a migration

Run without subcommands for the TUI. On Hosts use ↑/↓ to move the active cursor (›), **Space** to confirm the source (✓), **Tab** to focus Target, then ↑/↓ and **Space** to confirm the destination. Moving the cursor does not change a confirmed host. **Enter** inspects only after two distinct hosts are confirmed; select a project with Enter. On the default Express screen, review the data, local backup location and expected interruption. **One uppercase M starts the move.** To adjust path/components or plan custom/unsupported public routing, press **a** instead; then Enter previews the detailed plan and uppercase M opens routing selection. The new durable wizard then requires backup, dependency and writer-fencing attestations before a second deliberate M starts the move. Progress shows the current phase and stream speed. Esc/q during the transfer requests rollback. After automatic engine verification the guided application/proxy/TLS/DNS/final checklist continues. Esc leaves the saved checklist; r at Hosts resumes it. The CLI report includes stream digests.

For automation, **no `--yes` means plan only**, even when `--dry-run` is omitted:

```sh
dockshift migrate --from old-node --to new-node --project guild --destination /srv/guild --mode cold --yes
```

Results are JSON on stdout; the CLI prints phase changes on stderr. Tracing writes phase names only to private daily files under `$XDG_DATA_HOME/dockshift/logs` (default `~/.local/share`). Resolved Compose metadata and DB command output are not logged. Reports may contain site names, paths, port numbers and artifact hashes; treat them as private.

## What moves

- Project files (including `.env` and `env_file`s **inside** the chosen project directory). Top-level `.git` and identified raw DB bind directories are excluded. Review the directory beforehand: it must contain *only* material intended for the destination.
- PostgreSQL/PostGIS/pgvector: a custom-format dump of the configured database. MySQL/MariaDB: the configured database with routines/events/triggers. User/password values and supported `*_FILE` values are read **inside** the DB container. MySQL passwords travel in the tool's environment, not argv. This is not a full cluster/user/grants migration; provision custom roles/extensions/extra databases separately.
- Redis/Valkey: requests `BGSAVE`, waits for completion and checks successful persistence status and a strictly newer `LASTSAVE` before transferring the snapshot. Before stopping writers, the CLI verifies authenticated PING, layout, replication and command permissions. It accepts a direct, unambiguous `--requirepass` argument on the selected Redis/Valkey server, `REDIS_PASSWORD` / `VALKEY_PASSWORD` (or their `_FILE` variants), or passwordless local Redis. No parsing of shell commands, ACL files, process titles or arbitrary config files. Conflicting credentials, named ACL users, replicas and nonstandard persistence block the plan. Redis 7+ or Valkey with `ACL DRYRUN` is required. This version supports single-instance RDB loading at `/data/dump.rdb` (no AOF/cluster/custom directory); the snapshot is installed before the new server starts.
- MongoDB: gzip archive using the official database tools; credentials, when needed, go in a mode-0600 temporary tools config. Replica-set/sharded and separately provisioned users/topologies need operator validation.
- SQLite bind data under the project root (including WAL/SHM) is copied **after source application containers stop**. All writers must actually be stopped, including any external process. Extension matches are candidates, not proof of a DB engine.
- Named DB volumes are **never** transferred as raw appdata. Other new, project-owned named volumes are streamed with a temporary network-disabled Alpine helper. Externally managed/shared resources, anonymous mounts from the manifest, arbitrary absolute host binds, profiles and scaled services are deliberately not auto-migrated. An image which implicitly declares additional storage must supply explicit portable mounts in Compose. Absolute, dangling and out-of-tree project symlinks block preflight; out-of-tree secrets, certificates and build contexts are not migrated. Inspect and adapt them before migration.
- Optional `--proxy`: identify single-site Nginx/Caddy configurations with the project's published loopback upstreams, list their domains, and list sanitized metadata only. This Advanced metadata-only option never copies raw proxy configurations or certificate material; the separate, narrow Express Nginx path transfers only its verified individual certificate/key pair. Shared multi-site files and complex include layouts are left for manual review. This is **not** an automatic web-server, certificate, firewall or DNS cutover.
- Target resources must be **new**. No overwriting an existing project/path/volume/network, no runtime access acquisition, no probing unrelated hosts. TCP/UDP port and disk checks are point-in-time estimates, not reservations. Ensure Docker's storage filesystem also has adequate headroom.

## Consistency, relay, and recovery

**Cold** stops app services, takes logical DB snapshots while DB services run, stops DBs, and records the final project/archive/volume snapshots in a private staging directory on the source. **Hot** performs a live pre-copy and then takes a new authoritative frozen snapshot set. It is not zero-downtime replication. External writers and deploy systems must be fenced throughout.

Both transfer modes now use immutable artifacts. **Relay** streams them through the controller in bounded memory; **direct** uses source-to-target rsync with an independently verified target engine and pinned SSH keys. Direct routes that do not pass preflight fall back to relay. Final artifact SHA-256 and length are verified again on both hosts before target creation. Project archives are additionally compared against the extracted tree. Allow extra disk for the independent source and target staging copies.

### Resuming or rolling back an interrupted migration

New controller state directories are created privately (0700) even under a permissive umask. Existing group/other-writable or symlinked state paths are refused, not silently changed. If an older candidate created an unsafe path, verify its ownership and contents before correcting that specific path yourself; alternatively choose a private absolute `XDG_STATE_HOME` for a new operation, not for recovering a prior operation. A Docker preflight SSH exit 255 is retried once with a fresh non-multiplexed connection; writes and migrations are not retried automatically.

Each migration prints an operation ID and stores a private, fsync'ed atomic JSON journal in `$XDG_STATE_HOME/dockshift/jobs` (default `~/.local/state`). It records phase, host/engine identities, scoped ownership, snapshot checksums/lengths and a successful report, **not** resolved environments or database output. Keep that journal for the duration of migration. It is not a backup of the application.

```sh
dockshift jobs
dockshift recover OPERATION_ID               # inspect, no mutations
dockshift recover OPERATION_ID --yes         # resume only if frozen generation is safe
dockshift recover OPERATION_ID --rollback --yes  # explicitly discard owned incomplete target; restart original source
```

- A transport interruption while transferring a **fully frozen snapshot generation** retains that generation. Before resume, DockShift independently checks source engine/container identity and unchanged stopped timestamps, project-tree content, all snapshot digests, and existing destination artifact prefixes. Bytes are appended only to a matching prefix. A mismatched/corrupt snapshot or restarted source refuses resume. The operator must keep all external writers fenced, including privileged out-of-band writers to DB volumes.
- Interrupted preparation / snapshot creation cannot safely continue: roll back. After creation or starting a target is ambiguous, automatic reapply is forbidden. Inspect both hosts and fence target users before explicitly rolling back; new writes to the incomplete target would otherwise be discarded. The source original data/volumes are never deleted.
- Local process locks and source/target operation markers protect against concurrent DockShift operations. Each remote operation takes an exclusive associated lock. If a previous remote command still holds it, retry recovery only after that command exits. Unmarked/conflicting resources are not removed. An unmarked directory left by interrupted filesystem creation or lost journal requires operator inspection. Never manually clear a lock without validating both hosts.
- A successful verification is journaled before cleanup; repeating recovery returns the recorded report and cleans only verified staging. If the controller loses power, use the same journal and host aliases. Successful verification covers containers and published ports, not application-specific consistency. Inspect application records before switching DNS/proxy. By default source stays stopped. `--restart-source` is for isolated testing only (two writers).
- A handled failure attempts ownership-checked rollback and validates original container state. If rollback cannot be proved, staging is retained and the operation ID is reported. Do not retry blindly, run global prune, or delete original data.

## Export reports

```sh
dockshift report OPERATION_ID --format markdown --output migration.md
dockshift report OPERATION_ID --format json > migration.json
```

Reports identify the phase, operation, scoped paths, estimates, transferred artifact sizes/digests, confirmed ports (after success), and timestamped checkpoints. They work with no SSH connection. Explicit `--output` uses exclusive creation, mode 0600 and never overwrites an existing file. Reports may contain private infrastructure metadata; review before sharing.

## Dependency support

The build retains Rust 1.82. UTC timestamps use Jiff. The simple rectangular TUI is rendered with Ratatui widgets but does not invoke Ratatui's legacy constraint-layout cache. This avoids invoking the `lru 0.12.5` code paths flagged by [RUSTSEC-2026-0002](https://rustsec.org/advisories/RUSTSEC-2026-0002) and [RUSTSEC-2026-0253](https://rustsec.org/advisories/RUSTSEC-2026-0253); the transitive package remains in the lockfile. RustSec also flags the compile-time macro package `paste` as unmaintained ([RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436)). These are not suppressed and avoiding a known path is not a proof of absence of bugs. Ratatui 0.28.1 in the lockfile uses both legacy packages; 0.30.2 requires Rust 1.88. The candidate CI also confirms the linked CLI has no legacy layout/LRU symbols. Move to a maintained compatible Ratatui stack after validating an updated MSRV before declaring a stable release.

## Validation

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

Candidate CI also checks source and reachable Git history with checksum-pinned Gitleaks (redacted output) and author/committer address privacy. CI builds and tests the CLI and runs actual migrations between two disposable SSH-enabled Docker-in-Docker servers, including logical DB reads on the target, application volumes, file/SQLite integrity, preflight refusal and rollback. Never run the privileged fixture on a shared production engine. The artifact workflow builds Linux musl x86_64/aarch64 and macOS x86_64/arm64 binaries with SHA-256 files; it **does not publish** a GitHub Release. An archive or tool passing CI is not evidence that a particular production workload has been tested.


## Release-candidate gate

The artifact workflow produces Linux static musl x86_64/aarch64 and macOS x86_64/arm64 native archives with project and third-party notices, each with a separate SHA-256 checksum. Use the artifact from a successful Actions run for the exact revision and verify the tarball before unpacking it. Use only packages containing the verified notice bundle. No historical binary artifacts are carried into this repository.

```sh
sha256sum -c dockshift-x86_64-unknown-linux-musl.sha256 # Linux
# macOS: shasum -a 256 -c dockshift-aarch64-apple-darwin.sha256
tar -xzf dockshift-x86_64-unknown-linux-musl.tar.gz
./dockshift --version
./dockshift hosts
```

All repository fixtures use synthetic data. The separate [real-VPS acceptance checklist (Russian)](docs/vps-acceptance.ru.md) must be repeated for the new rc.8 remap, origin HTTPS and renewal flow before Stable. The source is available under MIT; creation of a stable release and publishing GitHub Releases remain separate decisions. Before stable release: complete real-VPS acceptance, pass the exact candidate CI/E2E matrix, re-check the RustSec warnings and the MSRV decision, verify the notice bundle and secret/personal-data history review, and obtain owner authorization.

See [CHANGELOG](CHANGELOG.md) and [Security and safe operation](SECURITY.md).

**SSH exit 255 during inventory?** The host list comes from local configuration; it is not a connectivity check. Run the read-only SSH command shown in the diagnostic on the same laptop, using the same account. Verify connectivity, the host fingerprint (independently), and noninteractive key/agent authentication. If SSH works but `docker compose ls` fails, check Compose v2 and the remote account's Docker permissions. See the [operator quickstart](docs/quickstart.ru.md).

**Dedicated source directory required.** Inventory can list a Compose project placed directly in a login home (including `/root`), but DockShift will not size, archive, migrate or resume it. Filesystem/system roots, shared parent directories and directories with top-level credential folders such as `.ssh` are also refused. Put only the intended project files into their own directory (e.g. `/srv/my-app` or `/root/my-app`), check relative volumes and `.env`, and redeploy from there before trying again. Moving the YAML alone does not change the running project's Compose labels. A dedicated directory is still not a substitute for reviewing the files you intend to copy.

## Guided infrastructure cutover (rc.3)

[Six-stage operator guide (RU)](docs/cutover.ru.md). The detailed guided workflow is available in Advanced mode; Express remains the default. It never silently installs shared proxy configs, edits DNS, issues certificates, or declares external acceptance. Select no-web for bots/internal workloads, or explicitly list the web endpoints and intended published upstreams. Confirmed apply checks a config-only archive (selected Compose manifests, .env and relative env_file inputs) in private staging on the target before stopping any writers. Unresolved include/extends and external configuration files may require a self-contained manifest or manual preparation; these errors fail closed before downtime. Dry-run makes no copies and reports both Compose versions. Full canonical model equality is checked twice; Compose v2.32.1 and v5.8.1 bind.create_host_path default serialization is normalized without equating true and false. Differences show field groups only (no resolved values). The preflight is re-run before transfer; checklist confirmations and successful operator-provided TLS receipt lines are saved in the private migration journal. For web cutover, origin TLS precedes DNS, followed by public TLS and final application acceptance. If a target startup attempt may have accepted writes, guided rollback is intentionally refused; retain both copies and reconcile manually. The lower-level `migrate` CLI remains available for scripts and disposable fixtures and does not provide wizard attestations. Use `wizard prepare`, `wizard status`, `wizard confirm`, `wizard apply`, and `wizard export` for guided production planning.
