use super::{
    journal::{Journal, Phase, Store},
    planner::Plan,
    recovery as rec, verifier,
};
use crate::{
    cli::{Mode, Transfer},
    discovery::{
        compose::{self, VolumeKind},
        database::{db_script, Db},
        redis,
    },
    error::Error,
    ssh::{
        session::{id, script, Session},
        transfer::Receipt,
    },
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug)]
pub enum Event {
    Phase(&'static str),
    Bytes(String, u64),
    Note(String),
}
pub(crate) type Notify<'a> = &'a (dyn Fn(Event) + Sync);
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Summary {
    pub operation_id: String,
    pub target: String,
    pub path: String,
    pub artifacts: Vec<Receipt>,
    pub ports: Vec<u16>,
    pub source_running: bool,
    pub note: String,
    #[serde(default)]
    pub port_override: Option<String>,
    #[serde(default)]
    pub remaps: Vec<super::ports::Remap>,
    #[serde(default)]
    pub origin: Option<super::web::OriginReceipt>,
}
struct Run<'a> {
    s: &'a Session,
    t: &'a Session,
    p: &'a Plan,
    tmp: String,
    target_project: compose::Project,
    run_tag: String,
    verified_ports: Vec<u16>,
    origin: Option<super::web::OriginReceipt>,
    journal: &'a mut Journal,
    store: &'a Store,
    notify: Notify<'a>,
}
impl Run<'_> {
    fn event(&self, phase: &'static str) {
        tracing::info!(phase, "migration phase");
        (self.notify)(Event::Phase(phase));
    }
    async fn dc(&self, src: bool, tail: &[&str], label: &'static str) -> Result<String> {
        compose::command(
            if src { self.s } else { self.t },
            if src {
                &self.p.project
            } else {
                &self.target_project
            },
            if src {
                &self.p.project.root
            } else {
                &self.p.destination
            },
            tail,
            label,
        )
        .await
    }
    fn checkpoint(&mut self, phase: Phase, msg: &str) -> Result<()> {
        self.journal.phase = phase;
        self.journal
            .events
            .push(format!("{} {}", jiff::Timestamp::now(), msg));
        self.store.save(self.journal)
    }
    async fn record_snapshot(&mut self, command: &str, name: &str, warm: bool) -> Result<()> {
        let r = rec::snapshot(self.s, &self.journal.source_stage, name, command).await?;
        if warm {
            rec::transfer(
                self.s,
                self.t,
                &self.journal.source_stage,
                &self.tmp,
                &r,
                (self.p.options.transfer == Transfer::Direct)
                    .then_some(self.p.target_engine.as_str()),
                &|n| (self.notify)(Event::Bytes(name.into(), n)),
            )
            .await?;
        } else {
            self.journal.snapshots.push(r);
            self.store.save(self.journal)?;
        }
        Ok(())
    }
    async fn dumps(&mut self, prefix: &str) -> Result<()> {
        if !self.p.options.databases {
            return Ok(());
        }
        for svc in &self.p.model.services {
            if let Some(db) = svc.db {
                let name = format!("{prefix}{}.dump", svc.name);
                let cid = &self.p.containers[&svc.name];
                let cmd = if matches!(db, Db::Redis | Db::Valkey) {
                    redis::dump(cid)
                } else {
                    script(
                        r#"exec docker exec "$1" sh -eu -c "$2""#,
                        &[cid, &db_script(db, false)],
                    )
                };
                self.record_snapshot(&cmd, &name, !prefix.is_empty())
                    .await?;
            }
        }
        Ok(())
    }
    async fn files(&mut self, warm: bool) -> Result<()> {
        let mut args = vec![self.p.project.root.as_str(), ".git"];
        args.extend(self.p.model.db_binds.iter().map(String::as_str));
        let out = script(
            r#"root=$1;shift; for item do shift;set -- "$@" "--exclude=./$item";done;exec tar --sort=name -C "$root" "$@" -czf - ."#,
            &args,
        );
        self.record_snapshot(
            &out,
            if warm {
                "warm-files.tgz"
            } else {
                "project-files.tgz"
            },
            warm,
        )
        .await
    }
    async fn snapshot_volumes(&mut self) -> Result<()> {
        if !self.p.options.volumes {
            return Ok(());
        }
        for v in &self.p.model.volumes {
            if v.kind == VolumeKind::AppData {
                let out = script(
                    r#"exec docker run --rm --network none --mount "type=volume,source=$1,target=/vol,volume-nocopy,readonly" alpine:3.21 tar -C /vol -czf - ."#,
                    &[&v.name],
                );
                self.record_snapshot(&out, &format!("vol-{}.tgz", v.name), false)
                    .await?;
            }
        }
        Ok(())
    }
    async fn restore_volumes(&self) -> Result<()> {
        if !self.p.options.volumes {
            return Ok(());
        }
        for v in &self.p.model.volumes {
            if v.kind != VolumeKind::AppData {
                continue;
            }
            let file = format!("{}/vol-{}.tgz", self.tmp, v.name);
            self.t.run("restore owned application volume",r#"test "$(docker volume inspect -f '{{index .Labels "io.dockshift.run"}}' "$1")" = "$3"; docker run -i --rm --network none --mount "type=volume,source=$1,target=/vol,volume-nocopy" alpine:3.21 sh -ec 'cd /vol;find . -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +;exec tar -xzf -' < "$2""#,&[&v.name,&file,&self.run_tag]).await?;
        }
        Ok(())
    }
    async fn source_state(&self, s: &Session, frozen: bool) -> Result<String> {
        // Match original container identities, not mutable Compose names.
        let mut ids = self
            .p
            .containers
            .values()
            .map(String::as_str)
            .collect::<Vec<_>>();
        ids.sort_unstable();
        let data=s.run("reconcile source container state",r#"for c do docker inspect -f '{{.Id}} {{.State.Running}} {{.State.Status}} {{.State.StartedAt}} {{.State.FinishedAt}}' "$c";done"#,&ids).await?;
        let rows = data.lines().collect::<Vec<_>>();
        if rows.len() != ids.len() {
            bail!("source container identities changed")
        }
        for (row, want) in rows.iter().zip(ids.iter()) {
            let f = row.split_whitespace().collect::<Vec<_>>();
            if f.len() != 5 || f[0] != *want || (frozen && (f[1] != "false" || f[2] != "exited")) {
                bail!("source container changed or is not fully stopped")
            }
        }
        let actual = s
            .run(
                "reconcile source project membership",
                r#"docker ps -aq --no-trunc --filter "label=com.docker.compose.project=$1" | sort"#,
                &[&self.p.project.name],
            )
            .await?;
        if actual.lines().collect::<Vec<_>>() != ids {
            bail!("source project membership changed")
        }
        Ok(data)
    }
    // Confirmed apply only. A tiny config-only probe stays in owned, private
    // staging; no target container, destination path or source stop yet.
    async fn compare_before_stop(&self) -> Result<()> {
        self.event("Check target Compose before downtime");
        let probe = rec::snapshot(
            self.s,
            &self.journal.source_stage,
            "compose-probe.tgz",
            &compose::probe_archive(&self.p.project),
        )
        .await
        .context("cannot stage selected Compose and env files before downtime")?;
        rec::transfer(
            self.s,
            self.t,
            &self.journal.source_stage,
            &self.tmp,
            &probe,
            None,
            &|_| {},
        )
        .await?;
        let root = format!("{}/compose-probe", self.tmp);
        self.t.run("unpack private Compose probe", r#"umask 077; mkdir -m700 -- "$1"; tar --no-same-owner --no-same-permissions -C "$1" -xzf "$2/compose-probe.tgz""#, &[&root, &self.tmp]).await?;
        let mut target_probe = self.target_project.clone();
        let filename = format!(".dockshift-ports-{}.yaml", self.run_tag);
        super::ports::install_overlay(
            self.t,
            &mut target_probe,
            &root,
            &filename,
            &self.p.model,
            &self.p.remaps,
        )
        .await?;
        let checked = compose::compare(self.s, self.t, &self.p.project, &target_probe, &root, &self.p.remaps)
            .await.context("early target Compose validation failed before stopping source; check project-relative Compose/env_file/include dependencies")?;
        let model = compose::parse(&self.p.project, &checked)?;
        if serde_json::to_value(model)? != serde_json::to_value(&self.p.model)? {
            bail!("source topology changed since planning; no source service stopped");
        }
        // Both staging roots have already been ownership-checked and guarded.
        self.t
            .run(
                "discard private Compose probe",
                r#"rm -rf --one-file-system -- "$1/compose-probe"; rm -- "$1/compose-probe.tgz""#,
                &[&self.tmp],
            )
            .await?;
        self.s
            .run(
                "discard source Compose probe",
                r#"rm -- "$1/compose-probe.tgz""#,
                &[&self.journal.source_stage],
            )
            .await?;
        Ok(())
    }
    async fn freeze(&mut self) -> Result<()> {
        self.event("Prepare");
        self.source_state(self.s, false).await?;
        // Especially important with a saved plan or a changed Redis since dry-run.
        if self.p.options.databases {
            for svc in &self.p.model.services {
                if matches!(svc.db, Some(Db::Redis | Db::Valkey)) {
                    if let Some(reason) =
                        redis::blocker(self.s, &self.p.containers[&svc.name]).await?
                    {
                        bail!("{}: {reason}", svc.name);
                    }
                }
            }
        }
        Box::pin(self.compare_before_stop()).await?;
        if let Some(web) = &self.p.web {
            self.event("Validate selected domain certificate before downtime");
            Box::pin(super::web::prepare(
                self.s,
                self.t,
                web,
                &self.journal.source_stage,
                &self.tmp,
            ))
            .await?;
        }
        super::ports::check_free(self.t, &self.p.model, &self.p.remaps).await?;
        super::ports::verify_source(self.s, self.p).await?;
        super::ports::check_source_consumers(
            self.s,
            &self.p.remaps,
            self.p.web.as_ref().map(|w| w.site.source_port),
        )
        .await?;
        if self.journal.express_backup.is_some() {
            self.event("Prepare restore images before downtime");
            for svc in &self.p.model.services {
                if svc.db.is_some() {
                    self.t.run("prepare target DB image before downtime",r#"docker image inspect "$1" >/dev/null 2>&1 || docker pull "$1" >/dev/null"#,&[&svc.image]).await?;
                }
            }
        }
        self.checkpoint(Phase::Quiescing, "reserve snapshot generation")?;
        if self.p.options.mode == Mode::Hot {
            self.event("Live pre-copy");
            self.dumps("warm-").await?;
            self.files(true).await?;
        }
        self.event("Quiesce application writers");
        self.stop(false).await?;
        self.event("Dump");
        self.dumps("").await?;
        self.event("Quiesce databases");
        self.stop(true).await?;
        self.event("Freeze immutable snapshots");
        self.files(false).await?;
        self.snapshot_volumes().await?;
        // Proxy review is metadata only for every new operation in rc.3.
        self.journal.frozen_state = self.source_state(self.s, true).await?;
        self.checkpoint(Phase::Frozen, "complete frozen snapshot set")?;
        Ok(())
    }
    async fn reconcile_frozen(&self) -> Result<()> {
        if self.source_state(self.s, true).await? != self.journal.frozen_state {
            bail!("source was restarted after snapshot; rollback or inspect manually")
        }
        let mut args = vec![self.p.project.root.as_str(), ".git"];
        args.extend(self.p.model.db_binds.iter().map(String::as_str));
        let current=self.s.run("verify frozen source tree",r#"root=$1;shift;for item do shift;set -- "$@" "--exclude=./$item";done;bash -o pipefail -c 'tar --sort=name -C "$@" -czf - . | sha256sum' sh "$root" "$@""#,&args).await?;
        let expected = self
            .journal
            .snapshots
            .iter()
            .find(|r| r.artifact == "project-files.tgz")
            .context("missing project archive")?;
        if current.split_whitespace().next() != Some(expected.sha256.as_str()) {
            bail!("source project tree changed after snapshot")
        }
        // Cross-check every immutable artifact before permitting another transfer.
        for r in &self.journal.snapshots {
            rec::assert_receipt(
                self.s,
                &format!("{}/{}", self.journal.source_stage, r.artifact),
                r,
            )
            .await?;
        }
        Ok(())
    }
    async fn stop(&mut self, db: bool) -> Result<()> {
        let services = self
            .p
            .model
            .services
            .iter()
            .filter(|s| s.db.is_some() == db)
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>();
        if services.is_empty() {
            return Ok(());
        }
        let mut args = vec!["stop"];
        args.extend(services);
        self.journal.touched = true;
        self.store.save(self.journal)?;
        self.dc(true, &args, "quiesce source services").await?;
        Ok(())
    }
    async fn restore(&mut self) -> Result<()> {
        // Never start app writers until DB restores have completed successfully.
        for svc in &self.p.model.services {
            let Some(db) = svc.db else { continue };
            let file = format!("{}/{}.dump", self.tmp, svc.name);
            let cid = self
                .dc(false, &["ps", "-aq", &svc.name], "resolve new DB container")
                .await?;
            id(cid.trim())?;
            if self.p.options.databases && matches!(db, Db::Redis | Db::Valkey) {
                self.t
                    .run(
                        "restore RDB before starting Redis",
                        r#"docker cp "$1" "$2:/data/dump.rdb""#,
                        &[&file, cid.trim()],
                    )
                    .await?;
            }
            self.dc(false, &["start", &svc.name], "start target database")
                .await?;
            if self.p.options.databases && matches!(db, Db::Redis | Db::Valkey) {
                redis::target(self.t, cid.trim()).await?;
                // Detect a missing or mis-installed RDB before starting app writers.
                self.t.run("verify installed Redis RDB", r#"a=$(sha256sum -- "$1"); b=$(docker exec "$2" sha256sum /data/dump.rdb); test "${a%% *}" = "${b%% *}""#, &[&file, cid.trim()]).await?;
                continue;
            }
            if !self.p.options.databases {
                continue;
            }
            let ready = match db {
                Db::PostgreSql => "pg_isready -q -h 127.0.0.1",
                Db::Mysql => "mysqladmin --protocol=tcp -h 127.0.0.1 ping --silent",
                Db::MariaDb => "mariadb-admin --protocol=tcp -h 127.0.0.1 ping --silent",
                Db::Mongo => {
                    r#"mongosh --quiet --eval 'quit(db.adminCommand({ping:1}).ok ? 0 : 1)' "#
                }
                _ => unreachable!(),
            };
            self.t.run("wait for DB initialization",r#"n=0;until docker exec "$1" sh -ec "$2" >/dev/null 2>&1; do n=$((n+1)); test "$n" -lt 60; sleep 2;done"#,&[cid.trim(),ready]).await?;
            self.t
                .run(
                    "restore verified logical dump",
                    r#"docker exec -i "$1" sh -eu -c "$2" < "$3""#,
                    &[cid.trim(), &db_script(db, true), &file],
                )
                .await?;
        }
        self.dc(false, &["up", "-d", "--no-build"], "start target stack")
            .await?;
        Ok(())
    }
    async fn go(&mut self) -> Result<()> {
        self.reconcile_frozen().await?;
        if self.journal.express_backup.is_some() {
            self.event("Save independent local backup");
            Box::pin(super::express::retain(self.s, self.journal)).await?;
        }
        self.event("Sync");
        for r in self.journal.snapshots.clone() {
            let name = r.artifact.clone();
            let reused = rec::transfer(
                self.s,
                self.t,
                &self.journal.source_stage,
                &self.tmp,
                &r,
                (self.p.options.transfer == Transfer::Direct)
                    .then_some(self.p.target_engine.as_str()),
                &|n| (self.notify)(Event::Bytes(name.clone(), n)),
            )
            .await?;
            self.journal.transferred.retain(|v| v.artifact != name);
            self.journal.transferred.push(r);
            self.checkpoint(
                Phase::Frozen,
                &format!("verified {name}; reused {reused} bytes"),
            )?;
        }
        self.reconcile_frozen().await?;
        if self.journal.express_backup.is_some() {
            self.event("Test backup restoration");
            Box::pin(super::express::rehearse(self.t, self.journal)).await?;
        }
        if let Some(web) = &self.p.web {
            Box::pin(super::web::verify_staged(self.t, web, &self.tmp)).await?;
        }
        self.checkpoint(
            Phase::Applying,
            "begin target creation; automatic reapply prohibited",
        )?;
        // An interrupted mkdir is reconciled via the inode receipt, never inferred.
        self.journal.claimed = true;
        self.store.save(self.journal)?;
        self.t.run("reserve destination",r#"umask 077; mkdir -m700 -- "$1"; stat -c '%d:%i' -- "$1" > "$2/inode";sync -f "$2/inode""#,&[&self.p.destination,&self.tmp]).await?;
        self.t.run("unpack and independently compare project files",r#"mkdir -m700 -- "$1/files";tar -C "$1/files" --numeric-owner --same-owner --same-permissions -xzf "$1/project-files.tgz";tar -C "$1/files" -dzf "$1/project-files.tgz" >/dev/null"#,&[&self.tmp]).await?;
        // Never allow rsync/tar to change the 0700 destination root even transiently.
        self.t
            .run(
                "promote copied files under protected root",
                r#"find "$1/files" -mindepth 1 -maxdepth 1 -exec mv -t "$2" -- {} +"#,
                &[&self.tmp, &self.p.destination],
            )
            .await?;

        // Persist exactly the confirmed host-port overlay before comparison.
        let port_override = format!(".dockshift-ports-{}.yaml", self.run_tag);
        super::ports::install_overlay(
            self.t,
            &mut self.target_project,
            &self.p.destination,
            &port_override,
            &self.p.model,
            &self.p.remaps,
        )
        .await?;
        // Never operate on a different effective Compose model at the target.
        let raw = compose::compare(
            self.s,
            self.t,
            &self.p.project,
            &self.target_project,
            &self.p.destination,
            &self.p.remaps,
        )
        .await
        .context("final Compose validation failed; no target container started")?;
        let actual = compose::parse(&self.p.project, &raw)?;
        if serde_json::to_value(actual)? != serde_json::to_value(&self.p.model)? {
            bail!("source topology changed since planning");
        }
        // Raw proxy files are never installed or copied in rc.3.
        self.event("Volumes");
        // Recheck target identities before Docker creates resources.
        let found=self.t.run("recheck project collisions",r#"docker ps -aq --filter "label=com.docker.compose.project=$1"; docker volume ls -q --filter "label=com.docker.compose.project=$1"; docker network ls -q --filter "label=com.docker.compose.project=$1""#,&[&self.p.project.name]).await?;
        if !found.trim().is_empty() {
            bail!("target project appeared during transfer")
        }
        for v in &self.p.model.volumes {
            let collision = self
                .t
                .run(
                    "recheck named volume",
                    r#"docker volume inspect "$1" >/dev/null 2>&1 && echo exists || :"#,
                    &[&v.name],
                )
                .await?;
            if !collision.trim().is_empty() {
                bail!("target volume appeared during transfer")
            }
        }
        for n in &self.p.model.networks {
            let collision = self
                .t
                .run(
                    "recheck network",
                    r#"docker network inspect "$1" >/dev/null 2>&1 && echo exists || :"#,
                    &[n],
                )
                .await?;
            if !collision.trim().is_empty() {
                bail!("target network appeared during transfer")
            }
        }
        // Label resources with an unguessable, migration-specific identifier.
        // Project name alone is not ownership evidence during rollback.
        let mut overlay = serde_json::Map::new();
        for section in ["services", "networks", "volumes"] {
            if let Some(entries) = raw[section].as_object() {
                overlay.insert(
                    section.into(),
                    serde_json::Value::Object(
                        entries
                            .keys()
                            .map(|name| {
                                (
                                    name.clone(),
                                    serde_json::json!({"labels":{"io.dockshift.run":self.run_tag}}),
                                )
                            })
                            .collect(),
                    ),
                );
            }
        }
        let filename = format!(".dockshift-{}.json", self.run_tag);
        let full = format!("{}/{}", self.p.destination, filename);
        self.t
            .input(
                "record migration ownership",
                r#"umask 077;set -C;cat > "$1""#,
                &[&full],
                &serde_json::to_vec(&overlay)?,
            )
            .await?;
        self.target_project.files.push(filename);
        self.journal.created = true;
        self.store.save(self.journal)?;
        super::ports::check_free(self.t, &self.p.model, &self.p.remaps).await?;
        self.dc(false, &["create", "--build"], "create new target resources")
            .await?;
        // A concurrent external deploy could create a namesake after preflight.
        // Never seed / restore a resource unless Docker confirms this run owns it.
        for volume in &self.p.model.volumes {
            self.t.run("verify target volume ownership",r#"test "$(docker volume inspect -f '{{index .Labels "io.dockshift.run"}}' "$1")" = "$2""#,&[&volume.name,&self.run_tag]).await?;
        }
        for network in &self.p.model.networks {
            self.t.run("verify target network ownership",r#"test "$(docker network inspect -f '{{index .Labels "io.dockshift.run"}}' "$1")" = "$2""#,&[network,&self.run_tag]).await?;
        }
        for service in &self.p.model.services {
            let cid = self
                .dc(
                    false,
                    &["ps", "-aq", &service.name],
                    "resolve owned target container",
                )
                .await?;
            id(cid.trim())?;
            self.t.run("verify target service ownership",r#"test "$(docker inspect -f '{{index .Config.Labels "io.dockshift.run"}}' "$1")" = "$2""#,&[cid.trim(),&self.run_tag]).await?;
        }
        self.restore_volumes().await?;
        self.event("Restore / Up");
        // Persist before the first target DB/application process might accept
        // writes. From this point guided operations fail closed; an unknown
        // external writer may have changed the target even if health failed.
        if let Some(g) = self.journal.guide.as_mut() {
            g.target_start_attempted = true;
            self.store.save(self.journal)?;
        }
        if self.journal.express_backup.is_some() {
            self.journal.express_target_start_attempted = true;
            self.store.save(self.journal)?;
        }
        self.restore().await?;
        self.event("Verify");
        let services = self
            .p
            .model
            .services
            .iter()
            .map(|s| s.name.clone())
            .collect::<Vec<_>>();
        verifier::verify(self.t, &self.target_project, &self.p.destination, &services).await?;
        self.verified_ports =
            verifier::published_ports(self.t, &self.target_project, &self.p.destination, &services)
                .await?;
        super::ports::verify(self.t, &self.target_project, &self.p.destination, self.p).await?;
        if super::ports::effective(&self.p.model, &self.p.remaps)
            .iter()
            .any(|port| !self.verified_ports.contains(port))
        {
            bail!("target is missing a requested published port");
        }
        if let Some(web) = &self.p.web {
            self.event("Install selected site and verify origin HTTPS");
            self.journal.events.push(format!(
                "{} begin operation-owned site installation; no DNS changes",
                jiff::Timestamp::now()
            ));
            self.store.save(self.journal)?;
            match Box::pin(super::web::install(self.t, web, &self.tmp, &self.run_tag)).await {
                Ok(receipt) => self.origin = Some(receipt),
                Err(e) => {
                    self.journal.events.push(format!(
                        "{} site installation not completed: {e}",
                        jiff::Timestamp::now()
                    ));
                    self.store.save(self.journal)?;
                    return Err(e);
                }
            }
            self.journal.events.push(format!(
                "{} origin HTTPS verified for own site",
                jiff::Timestamp::now()
            ));
            self.store.save(self.journal)?;
        }
        if self.p.options.restart_source {
            self.dc(true, &["start"], "restart source by request")
                .await?;
        }
        Ok(())
    }
    async fn rollback(&self) -> Result<()> {
        self.event("Rollback");
        let s = self.s.uncancelled();
        let t = self.t.uncancelled();
        if self.journal.express_backup.is_some() {
            super::express::tidy(&t, &self.run_tag).await?;
        }
        if self.journal.claimed {
            t.run(
                "verify target ownership before rollback",
                r#"if test -e "$1" || test -L "$1";then test ! -L "$1";test "$(stat -c '%d:%i' -- "$1")" = "$(cat "$2/inode")";fi"#,
                &[&self.p.destination, &self.tmp],
            )
            .await?;
            // Only project-labelled resources, never system-wide prune or an
            // existing DB. Do not use down -v on an unverified mutable manifest.
            if self.journal.created {
                t.run("remove only resources owned by this migration",r#"containers=$(docker ps -aq --filter "label=com.docker.compose.project=$1" --filter "label=io.dockshift.run=$2"); for c in $containers;do docker rm -fv "$c" >/dev/null;done; volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$1" --filter "label=io.dockshift.run=$2"); for v in $volumes;do docker volume rm "$v" >/dev/null;done; nets=$(docker network ls -q --filter "label=com.docker.compose.project=$1" --filter "label=io.dockshift.run=$2");for n in $nets;do docker network rm "$n" >/dev/null;done"#,&[&self.p.project.name,&self.run_tag]).await?;
            }
            t.run("remove verified migration directory",r#"if test -e "$1" || test -L "$1";then test ! -L "$1";test "$(stat -c '%d:%i' -- "$1")" = "$(cat "$2/inode")";rm -rf --one-file-system -- "$1";fi"#,&[&self.p.destination,&self.tmp]).await?;
        }
        if self.journal.touched {
            self.source_state(&s, false).await?;
            // If another target stack appeared, do not enable a second writer.
            let others = t
                .run(
                    "check target has no live project writers",
                    r#"docker ps -q --filter "label=com.docker.compose.project=$1""#,
                    &[&self.p.project.name],
                )
                .await?;
            if !others.trim().is_empty() {
                bail!("target has a live project outside this migration; no source restart")
            }
            for db in [true, false] {
                for svc in self
                    .p
                    .model
                    .services
                    .iter()
                    .filter(|v| v.db.is_some() == db)
                {
                    s.run(
                        "restore original container",
                        r#"docker start "$1" >/dev/null"#,
                        &[&self.p.containers[&svc.name]],
                    )
                    .await?;
                }
            }
            verifier::verify(
                &s,
                &self.p.project,
                &self.p.project.root,
                &self
                    .p
                    .model
                    .services
                    .iter()
                    .map(|s| s.name.clone())
                    .collect::<Vec<_>>(),
            )
            .await?;
        }
        Ok(())
    }
}
async fn engines(s: &Session, t: &Session, plan: &Plan) -> Result<()> {
    let check = "docker info -f '{{.ID}}'";
    if s.run("identify source engine", check, &[]).await?.trim() != plan.source_engine
        || t.run("identify target engine", check, &[]).await?.trim() != plan.target_engine
    {
        bail!("SSH aliases now identify a different Docker engine")
    }
    Ok(())
}
async fn finish_cleanup(s: &Session, t: &Session, j: &Journal) -> Result<()> {
    rec::cleanup(t, &j.target_stage, &j.plan.project.name, &j.id).await?;
    rec::cleanup(s, &j.source_stage, &j.plan.project.name, &j.id).await?;
    Ok(())
}
async fn work(
    s: &Session,
    t: &Session,
    store: &Store,
    j: &mut Journal,
    new: bool,
    rollback: bool,
    notify: Notify<'_>,
) -> Result<Option<Summary>> {
    let plan = j.plan.clone();
    super::ports::validate(&plan.model, &plan.remaps)?;
    super::web::validate_for_plan(&plan)?;
    engines(s, t, &plan).await?;
    if matches!(j.phase, Phase::Committed | Phase::RolledBack) {
        finish_cleanup(s, t, j).await?;
        return Ok(j.summary.clone());
    }
    if new {
        (notify)(Event::Note(format!("Operation ID: {}", j.id)));
        rec::acquire(s, &j.source_stage, &plan.project.name, &j.id).await?;
        if let Err(e) = rec::acquire(t, &j.target_stage, &plan.project.name, &j.id).await {
            rec::cleanup(&s.uncancelled(), &j.source_stage, &plan.project.name, &j.id).await?;
            return Err(e.context("target reservation failed; inspect operation journal"));
        }
    } else {
        (notify)(Event::Note(format!("Recover operation {}", j.id)));
        if !rollback && j.phase != Phase::Frozen {
            bail!("safe resume requires a completed frozen snapshot set; use recover --rollback --yes after inspecting both hosts")
        }
        if rollback && j.phase == Phase::Preparing && !j.touched && !j.claimed {
            j.phase = Phase::RolledBack;
            store.save(j)?;
            finish_cleanup(s, t, j).await?;
            return Ok(None);
        }
    }
    rec::owned(s, &j.source_stage, &plan.project.name, &j.id).await?;
    rec::owned(t, &j.target_stage, &plan.project.name, &j.id).await?;
    let ss = s.guarded(&j.source_stage);
    let tt = t.guarded(&j.target_stage);
    let mut run = Run {
        s: &ss,
        t: &tt,
        p: &plan,
        tmp: j.target_stage.clone(),
        target_project: plan.project.clone(),
        run_tag: j.id.clone(),
        verified_ports: vec![],
        origin: None,
        journal: j,
        store,
        notify,
    };
    if rollback {
        run.rollback().await?;
        run.checkpoint(Phase::RolledBack, "rollback completed")?;
    } else {
        let result = async {
            if new {
                run.freeze().await?
            }
            run.go().await
        }
        .await;
        if let Err(cause) = result {
            // A transfer may be interrupted after a partially successful write;
            // preserve that immutable set on transport failure. Other errors
            // and explicit cancellation use ownership-checked rollback.
            if run.journal.phase == Phase::Frozen
                && interrupted(&cause)
                && !ss.cancel.is_cancelled()
            {
                bail!("transfer interrupted: {cause:#}; frozen snapshots retained. Use dockshift recover {} --yes or --rollback --yes",run.run_tag)
            }
            if !new && run.journal.phase == Phase::Frozen {
                bail!("recovery stopped before target creation: {cause:#}; inspect operation {}, then explicitly roll back or retry",run.run_tag)
            }
            if run
                .journal
                .guide
                .as_ref()
                .is_some_and(|g| g.target_start_attempted)
                || run.journal.express_target_start_attempted
            {
                bail!("target startup may have accepted writes; source remains stopped and target retained. Fence both sides and reconcile manually before any restart. Operation {}: {cause:#}",run.run_tag)
            }
            let rollback_result = run.rollback().await;
            if let Err(e) = rollback_result {
                bail!("migration failed: {cause:#}; rollback incomplete: {e:#}; operation {} retained",run.run_tag)
            }
            run.checkpoint(Phase::RolledBack, "rollback completed")?;
            finish_cleanup(&s.uncancelled(), &t.uncancelled(), run.journal).await?;
            return Err(cause.context("migration failed; rollback completed"));
        }
        let summary = Summary {
            operation_id: run.run_tag.clone(),
            target: t.host.clone(),
            path: plan.destination.clone(),
            artifacts: run.journal.transferred.clone(),
            ports: run.verified_ports.clone(),
            source_running: plan.options.restart_source,
            port_override: (!plan.remaps.is_empty())
                .then(|| format!(".dockshift-ports-{}.yaml", run.run_tag)),
            remaps: plan.remaps.clone(),
            origin: run.origin.clone(),
            note: if let Some(dir) = &run.journal.express_backup {
                let mut note=format!("Application containers and declared ports verified. Local backup: {dir}. Source remains stopped; never run two writers.");
                if !plan.remaps.is_empty() {
                    note.push_str(&format!(" Port remap persistent override: .dockshift-ports-{}.yaml; include it in every subsequent Compose invocation.",run.run_tag));
                }
                if let Some(web) = &plan.web {
                    note.push_str(&format!(" Own Nginx site and trusted origin HTTPS verified for {} at {} (upstream {}). Check business data before manually changing DNS. Temporary certificate; after DNS use dockshift web-finish {} --yes (existing Certbot/account/timer required).",web.site.domain,web.target_ip,web.target_port,run.run_tag));
                } else {
                    note.push_str(" Check bot response and data before changing DNS/proxy/TLS. No proxy or DNS configuration was changed.");
                }
                note
            } else {
                "Update DNS/proxy only after verifying the target. Source data was not deleted."
                    .into()
            },
        };
        run.journal.summary = Some(summary);
        run.checkpoint(
            Phase::Committed,
            "verified target; commit recorded before cleanup",
        )?;
    }
    finish_cleanup(&s.uncancelled(), &t.uncancelled(), run.journal).await?;
    Ok(run.journal.summary.clone())
}
fn interrupted(e: &anyhow::Error) -> bool {
    let x = format!("{e:#}");
    x.contains("255")
        || x.contains("Broken pipe")
        || x.contains("timed out")
        || x.contains("stalled")
}
pub async fn execute(s: &Session, t: &Session, plan: &Plan, notify: Notify<'_>) -> Result<Summary> {
    if !plan.blockers.is_empty() {
        return Err(Error::Preflight(plan.blockers.join("; ")).into());
    }
    crate::discovery::scope::check_source(s, &plan.project.root).await?;
    let (store, mut j) = Store::create(plan)?;
    execute_prepared(s, t, &store, &mut j, notify).await
}
pub(crate) async fn execute_prepared(
    s: &Session,
    t: &Session,
    store: &Store,
    j: &mut Journal,
    notify: Notify<'_>,
) -> Result<Summary> {
    if j.phase != Phase::Preparing || !j.plan.blockers.is_empty() {
        bail!("operation not ready")
    }
    work(s, t, store, j, true, false, notify)
        .await
        .with_context(|| format!("operation {}", j.id))?
        .context("no successful summary")
}
pub async fn recover(
    s: &Session,
    t: &Session,
    store: &Store,
    j: &mut Journal,
    rollback: bool,
    notify: Notify<'_>,
) -> Result<Option<Summary>> {
    if j.express_backup.is_some()
        && rollback
        && (j.phase == Phase::Committed || j.express_target_start_attempted)
    {
        bail!("Express target may have accepted writes; destructive rollback refused; reconcile data manually")
    }
    if let Some(g) = &j.guide {
        if !g.apply_started {
            bail!("guided migration has not started; use wizard apply after preparation")
        }
        if rollback && (j.phase == Phase::Committed || g.target_start_attempted) {
            bail!("guided target may have accepted writes; reconcile target data manually, not destructive rollback")
        }
    }
    // Older versions could prepare a frozen archive of an entire home.
    // Never resume its transfer; leave ownership-checked rollback available.
    if !rollback && j.phase == Phase::Frozen {
        if j.snapshots.iter().any(|r| r.artifact.starts_with("proxy-")) {
            bail!("legacy frozen operation contains raw proxy configurations; inspect and roll back safely instead of transferring them")
        }
        crate::discovery::scope::check_source(s, &j.plan.project.root).await?;
    }
    work(s, t, store, j, false, rollback, notify).await
}
