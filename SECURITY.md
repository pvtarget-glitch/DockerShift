# Security and safe operation

DockShift is an administrative migration tool, not a tenant isolation boundary. Docker access is root-equivalent. Use trusted host aliases and Compose manifests for two machines you administer. Independently validate host keys, keep SSH credentials in OpenSSH, and do not forward agents or expose a Docker TCP API.

Keep the private operation journal until verification or rollback completes. It includes infrastructure metadata, timestamps and archive fingerprints, not resolved Compose environments, file contents or credentials. Reports and the Express backup directory are private operational data. Move them outside every source checkout, keep ownership and restrictive permissions, and treat project archives or manifests as sensitive even if their names look harmless. Do not send real .env files, private SSH keys, logs containing tokens, database snapshots or production addresses when reporting a bug. Reproduce on a small synthetic fixture and include the exact version, failing phase and sanitized diagnostic. Do not paste production SSH aliases, addresses, environment values, database contents, private logs, operation journals, backup manifests, receiver credentials or screenshots that reveal them into a public issue or PR.

Treat any interruption during destination creation or app startup as ambiguous; fence both sides until state is reconciled. A journal or a completed checksum does not replace an independent backup and application-level data validation. The tool will not delete source volumes or overwrite an existing target. External writers and deployment systems must be paused by the operator.

If you discover a vulnerability, contact the repository maintainer privately through GitHub private vulnerability reporting **if enabled** or an existing verified private channel. Never send a secret as proof; describe its type and location with the value redacted. Do not open a public issue containing credentials, private paths or exploit instructions. No public security-reporting SLA is promised for the current release candidate.

Before disclosure, run the prepublication checks and review retained CI logs/archives and repository settings; a clean source scan alone does not establish that all previously uploaded material can be shared. See [the prepublication checklist](docs/prepublication-checklist.md).

See README for supported topologies and dependency/MSRV notes, and docs/vps-acceptance.ru.md for the separate real-VPS acceptance gate.
