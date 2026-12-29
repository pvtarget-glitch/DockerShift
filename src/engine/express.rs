//! Express never attests an operator's checklist. A committed manifest is a
//! receipt for a retained, local copy, not a declaration of business readiness.
use super::{
    executor,
    journal::{self, Journal, Store},
    planner::{self, Plan},
    recovery,
};
use crate::{
    config::state::{self, private_dir, trusted_ancestors},
    discovery::{compose::VolumeKind, database::Db},
    ssh::{
        session::{script, Session},
        transfer::Receipt,
    },
};
use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tempfile::NamedTempFile;

pub fn root() -> Result<PathBuf> {
    Ok(state::root()?.join("backups"))
}
fn space(dir: &Path, need: u64) -> Result<()> {
    trusted_ancestors(dir)?;
    let path = dir
        .ancestors()
        .find(|p| p.exists())
        .context("no local backup filesystem")?;
    if path.canonicalize()? != path || !path.is_dir() {
        bail!("local backup path has an indirect or non-directory component")
    }
    let out = std::process::Command::new("df")
        .arg("-Pk")
        .arg(path)
        .env("LC_ALL", "C")
        .output()?;
    let text = String::from_utf8(out.stdout)?;
    let free = text
        .lines()
        .last()
        .and_then(|l| l.split_whitespace().nth(3))
        .and_then(|x| x.parse::<u64>().ok())
        .context("cannot measure local backup disk")?;
    if !out.status.success() || free < need.saturating_add(65536) {
        bail!("insufficient local backup space (need estimate + 64 MiB free)")
    }
    Ok(())
}
fn supported(image: &str, db: Db) -> bool {
    let image = image.strip_prefix("docker.io/library/").unwrap_or(image);
    let (tag, kind) = match db {
        Db::Redis => ("redis:7", "redis"),
        Db::PostgreSql => ("postgres:16", "postgres"),
        _ => return false,
    };
    image.strip_prefix(tag).is_some_and(|s| {
        s.is_empty()
            || ((s.starts_with('.') || s.starts_with('-'))
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c)))
    }) && image.starts_with(kind)
}
pub fn eligible(p: &Plan) -> Result<()> {
    if !p.blockers.is_empty() {
        bail!("{}", p.blockers.join("; "))
    }
    if !p.options.copy_files
        || !p.options.volumes
        || !p.options.databases
        || p.options.restart_source
        || p.options.mode != crate::cli::Mode::Cold
        || p.options.transfer != crate::cli::Transfer::Relay
    {
        bail!("Express requires cold full-data relay; use Advanced")
    }
    for s in &p.model.services {
        if let Some(db) = s.db {
            if !supported(&s.image, db) {
                bail!("{}: restore rehearsal supports official PostgreSQL 16 / Redis 7 only; choose Advanced",s.name)
            }
        }
    }
    super::ports::validate(&p.model, &p.remaps)?;
    super::web::validate_for_plan(p)?;
    journal::check_directory()?;
    let b = root()?;
    state::check_private(&b)?;
    space(&b, p.size_kib)?;
    Ok(())
}
fn reserve(p: &Plan, id: &str) -> Result<PathBuf> {
    eligible(p)?;
    let base = root()?;
    state::ensure_private(&base)?;
    let dir = base.join(id);
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .context("cannot reserve new local backup; nothing overwritten")?;
    private_dir(&dir)?;
    File::open(&base)?.sync_all()?;
    Ok(dir)
}
pub fn backup_path(j: &Journal) -> Result<PathBuf> {
    let p = PathBuf::from(
        j.express_backup
            .as_deref()
            .context("missing Express backup path")?,
    );
    if p != root()?.join(&j.id) {
        bail!("backup base changed; restore original XDG_STATE_HOME before recovery")
    }
    private_dir(&p)?;
    Ok(p)
}
pub async fn db_scope(src: &Session, p: &Plan) -> Result<()> {
    for s in &p.model.services {
        if s.db == Some(Db::PostgreSql) {
            let cid = p
                .containers
                .get(&s.name)
                .context("missing PostgreSQL container")?;
            src.run("verify standalone PostgreSQL scope",r#"docker exec "$1" sh -eu -c "$2" >/dev/null"#,&[cid,include_str!("express_pg_scope.sh")]).await.with_context(||format!("{}: Express needs PostgreSQL 16, one application DB/role, no replication or custom tablespaces. Use Advanced with a separate full-cluster backup if outside this scope.",s.name))?;
        }
    }
    Ok(())
}
pub fn prepare(p: &Plan) -> Result<(Store, Journal)> {
    eligible(p)?;
    let (s, mut j) = Store::create(p)?;
    let dir = reserve(p, &j.id)?;
    j.express_backup = Some(
        dir.to_str()
            .context("backup path must be UTF-8")?
            .to_owned(),
    );
    s.save(&j)?;
    Ok((s, j))
}
pub async fn apply(
    src: &Session,
    dst: &Session,
    store: &Store,
    j: &mut Journal,
    notify: executor::Notify<'_>,
) -> Result<executor::Summary> {
    let p = &j.plan;
    let updated = planner::build(
        src,
        dst,
        p.project.clone(),
        p.destination.clone(),
        p.options.clone(),
    )
    .await?;
    eligible(&updated)?;
    db_scope(src, &updated).await?;
    backup_path(j)?;
    if updated.source_engine != p.source_engine
        || updated.target_engine != p.target_engine
        || updated.containers != p.containers
        || updated.remaps != p.remaps
        || updated.web != p.web
        || serde_json::to_value(&updated.model)? != serde_json::to_value(&p.model)?
    {
        bail!("project changed since preview; select it again")
    }
    j.plan = updated;
    store.save(j)?;
    executor::execute_prepared(src, dst, store, j, notify).await
}
fn validate_file(path: &Path, r: &Receipt) -> Result<()> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
        || m.len() != r.bytes
    {
        bail!("backup size, type or permission mismatch: {}", r.artifact)
    }
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    if format!("{:x}", h.finalize()) != r.sha256 {
        bail!("backup checksum mismatch: {}", r.artifact)
    }
    Ok(())
}
fn commit_text(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let path = dir.join(name);
    if path.try_exists()? {
        let mut old = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = old.metadata()?;
        if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.len() != bytes.len() as u64 {
            bail!("existing backup manifest differs; not overwritten")
        }
        let mut v = vec![];
        old.read_to_end(&mut v)?;
        if v != bytes {
            bail!("existing backup manifest differs; not overwritten")
        }
        return Ok(());
    }
    let mut f = NamedTempFile::new_in(dir)?;
    f.write_all(bytes)?;
    f.as_file()
        .set_permissions(fs::Permissions::from_mode(0o400))?;
    f.as_file().sync_all()?;
    f.persist_noclobber(path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}
fn complete(j: &Journal) -> Result<()> {
    let mut names = BTreeSet::from(["project-files.tgz".to_owned()]);
    for svc in &j.plan.model.services {
        if svc.db.is_some() {
            names.insert(format!("{}.dump", svc.name));
        }
    }
    for vol in &j.plan.model.volumes {
        if vol.kind == VolumeKind::AppData {
            names.insert(format!("vol-{}.tgz", vol.name));
        }
    }
    if j.snapshots.is_empty() || j.snapshots.len() != names.len() {
        bail!("incomplete backup snapshot set")
    }
    for r in &j.snapshots {
        recovery::artifact(&r.artifact)?;
        if !names.remove(&r.artifact) || r.bytes == 0 {
            bail!("unexpected, empty or duplicate backup artifact")
        }
    }
    Ok(())
}
/// Reads back the bytes from the operator's disk before marking them complete.
/// Existing complete files are checked, never replaced; interrupted temp files
/// have no manifest and cannot be mistaken for a usable backup.
pub async fn retain(s: &Session, j: &Journal) -> Result<()> {
    let dir = backup_path(j)?;
    complete(j)?;
    for r in &j.snapshots {
        let path = dir.join(&r.artifact);
        if !path.try_exists()? {
            space(&dir, r.bytes.div_ceil(1024))?;
            let f = NamedTempFile::new_in(&dir)?;
            let cmd = script(
                r#"exec cat -- "$1""#,
                &[&format!("{}/{}", j.source_stage, r.artifact)],
            );
            let mut child = s.spawn(&cmd, Stdio::null(), Stdio::from(f.as_file().try_clone()?))?;
            let st = tokio::select! {_=s.cancel.cancelled()=>return Err(anyhow!("local backup cancelled")),v=tokio::time::timeout(Duration::from_secs(3600),child.wait())=>v.context("local backup read timed out")??};
            if !st.success() {
                bail!(
                    "SSH failed reading snapshot {}; no backup committed",
                    r.artifact
                )
            }
            f.as_file()
                .set_permissions(fs::Permissions::from_mode(0o400))?;
            f.as_file().sync_all()?;
            validate_file(f.path(), r)?;
            f.persist_noclobber(&path)?;
        }
        validate_file(&path, r)?;
        if r.artifact.ends_with(".tgz")
            && !std::process::Command::new("tar")
                .arg("-tzf")
                .arg(&path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?
                .success()
        {
            bail!("unreadable backup archive: {}", r.artifact)
        }
    }
    let checks = j
        .snapshots
        .iter()
        .map(|r| format!("{}  {}\n", r.sha256, r.artifact))
        .collect::<String>();
    commit_text(&dir, "SHA256SUMS", checks.as_bytes())?;
    let m = serde_json::json!({"schema":1,"operation":j.id,"project":j.plan.project.name,"compose_files":j.plan.project.files,"model":j.plan.model,"snapshots":j.snapshots,"database_scope":"configured PostgreSQL application database and standalone Redis RDB only","contains_secrets":true,"application_acceptance":"not verified"});
    commit_text(&dir, "manifest.json", &serde_json::to_vec_pretty(&m)?)?;
    Ok(())
}
pub async fn tidy(t: &Session, run: &str) -> Result<()> {
    t.run("clean isolated Express restore rehearsals",r#"for c in $(docker ps -aq --filter "label=io.dockshift.rehearsal=$1"); do test "$(docker inspect -f '{{index .Config.Labels "io.dockshift.rehearsal"}}' "$c")" = "$1"; docker rm -fv "$c" >/dev/null;done"#,&[run]).await?;
    Ok(())
}
pub async fn rehearse(t: &Session, j: &Journal) -> Result<()> {
    let dir = backup_path(j)?;
    complete(j)?;
    tidy(t, &j.id).await?;
    for r in &j.snapshots {
        validate_file(&dir.join(&r.artifact), r)?;
        recovery::assert_receipt(t, &format!("{}/{}", j.target_stage, r.artifact), r).await?;
    }
    for svc in &j.plan.model.services {
        let Some(db) = svc.db else { continue };
        if !supported(&svc.image, db) {
            bail!("unsupported Express database")
        }
        t.run("restore backup in isolated disposable database (no ports, no application)",include_str!("rehearse.sh"),&[&j.id,&svc.image,if db==Db::Redis{"redis"}else{"postgres"},&format!("{}/{}.dump",j.target_stage,svc.name)]).await.with_context(||format!("{}: standalone restore rehearsal failed before business startup; inspect database compatibility",svc.name))?;
    }
    commit_text(&dir,"RESTORE-CHECK.txt",b"Every listed archive was read and checked. Each supported DB snapshot was loaded in a disposable, isolated database on target. Application behavior, DNS and TLS have not been verified.\n")?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn untrusted_parent_blocks_before_backup() {
        let d = tempfile::tempdir().unwrap();
        let other = d.path().join("shared");
        fs::create_dir(&other).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(trusted_ancestors(&other.join("child")).is_err());
    }
    #[test]
    fn exact_images() {
        assert!(supported("redis:7-alpine", Db::Redis));
        assert!(supported(
            "docker.io/library/postgres:16.5-alpine",
            Db::PostgreSql
        ));
        assert!(!supported("some-registry/redis:7", Db::Redis));
        assert!(!supported("redis:70", Db::Redis));
        assert!(!supported("mysql:8", Db::Mysql));
    }
    #[test]
    fn refuses_truncated_corrupt_public_and_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x");
        let r = Receipt {
            artifact: "x.dump".into(),
            bytes: 3,
            sha256: format!("{:x}", Sha256::digest(b"abc")),
        };
        for (value, private, ok) in [
            ("abc", true, true),
            ("ab", true, false),
            ("abx", true, false),
            ("abc", false, false),
        ] {
            fs::write(&p, value).unwrap();
            fs::set_permissions(
                &p,
                fs::Permissions::from_mode(if private { 0o600 } else { 0o644 }),
            )
            .unwrap();
            assert_eq!(validate_file(&p, &r).is_ok(), ok);
        }
        let l = dir.path().join("link");
        std::os::unix::fs::symlink(p, &l).unwrap();
        assert!(validate_file(&l, &r).is_err());
        assert!(space(dir.path(), u64::MAX).is_err());
        commit_text(dir.path(), "m", b"one").unwrap();
        assert!(commit_text(dir.path(), "m", b"two").is_err());
        assert_eq!(fs::read(dir.path().join("m")).unwrap(), b"one");
    }
}
