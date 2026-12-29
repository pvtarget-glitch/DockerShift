//! Durable, private controller-side recovery metadata. No resolved env or DB output.
use super::executor::Summary;
use super::planner::Plan;
use crate::{config::state, ssh::transfer::Receipt};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Preparing,
    Quiescing,
    Frozen,
    Applying,
    Committed,
    RolledBack,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Journal {
    pub schema: u32,
    pub id: String,
    pub plan: Plan,
    pub phase: Phase,
    pub source_stage: String,
    pub target_stage: String,
    pub touched: bool,
    pub claimed: bool,
    pub created: bool,
    pub frozen_state: String,
    pub snapshots: Vec<Receipt>,
    pub transferred: Vec<Receipt>,
    pub events: Vec<String>,
    pub summary: Option<Summary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guide: Option<super::cutover::Guide>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub express_backup: Option<String>,
    #[serde(default)]
    pub express_target_start_attempted: bool,
    #[serde(default)]
    pub renewal: Option<super::web::RenewalReceipt>,
}
pub struct Store {
    path: PathBuf,
    _lock: File,
}
fn path() -> Result<PathBuf> {
    Ok(state::root()?.join("jobs"))
}
/// Check the journal location during a read-only Express preview.
pub(crate) fn check_directory() -> Result<()> {
    state::check_private(&path()?)
}
pub fn directory() -> Result<PathBuf> {
    let dir = path()?;
    state::ensure_private(&dir)?;
    Ok(dir)
}
fn valid_id(id: &str) -> Result<()> {
    if id.len() != 24
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        bail!("invalid migration operation id")
    }
    Ok(())
}
impl Store {
    fn open(dir: &Path, id: &str) -> Result<Self> {
        valid_id(id)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(format!("{id}.lock")))?;
        // Advisory process lock is released by the kernel on SIGKILL.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            bail!("migration operation is already active")
        }
        Ok(Self {
            path: dir.join(format!("{id}.json")),
            _lock: lock,
        })
    }
    pub fn create(plan: &Plan) -> Result<(Self, Journal)> {
        Self::create_inner(plan, None)
    }
    pub fn create_guided(plan: &Plan, guide: super::cutover::Guide) -> Result<(Self, Journal)> {
        Self::create_inner(plan, Some(guide))
    }
    fn create_inner(plan: &Plan, guide: Option<super::cutover::Guide>) -> Result<(Self, Journal)> {
        use std::io::Read;
        let mut random = [0u8; 12];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let id = random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let store = Self::open(&directory()?, &id)?;
        if store.path.exists() {
            bail!("unexpected operation id collision")
        }
        let j = Journal {
            schema: 1,
            id: id.clone(),
            plan: plan.clone(),
            phase: Phase::Preparing,
            source_stage: format!(
                "{}/.dockshift-job-{id}",
                crate::ssh::session::parent(&plan.project.root)?
            ),
            target_stage: format!(
                "{}/.dockshift-job-{id}",
                crate::ssh::session::parent(&plan.destination)?
            ),
            touched: false,
            claimed: false,
            created: false,
            frozen_state: String::new(),
            snapshots: vec![],
            transferred: vec![],
            events: vec![],
            summary: None,
            guide,
            express_backup: None,
            express_target_start_attempted: false,
            renewal: None,
        };
        store.save(&j)?;
        Ok((store, j))
    }
    pub fn load(id: &str) -> Result<(Self, Journal)> {
        let s = Self::open(&directory()?, id)?;
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&s.path)?;
        let j: Journal = serde_json::from_reader(f)?;
        if j.schema != 1
            || j.id != id
            || j.source_stage
                != format!(
                    "{}/.dockshift-job-{id}",
                    crate::ssh::session::parent(&j.plan.project.root)?
                )
            || j.target_stage
                != format!(
                    "{}/.dockshift-job-{id}",
                    crate::ssh::session::parent(&j.plan.destination)?
                )
        {
            bail!("invalid or unsupported journal")
        }
        Ok((s, j))
    }
    pub fn save(&self, j: &Journal) -> Result<()> {
        let dir = self.path.parent().context("missing journal directory")?;
        let mut f = tempfile::NamedTempFile::new_in(dir)?;
        f.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        serde_json::to_writer_pretty(f.as_file_mut(), j)?;
        f.write_all(b"\n")?;
        f.as_file().sync_all()?;
        f.persist(&self.path)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }
    pub fn list() -> Result<Vec<serde_json::Value>> {
        let mut rows = Vec::new();
        for f in fs::read_dir(directory()?)? {
            let f = f?;
            if f.path().extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(f.path())?;
            let j: Journal = serde_json::from_reader(raw)?;
            rows.push(serde_json::json!({"id":j.id,"project":j.plan.project.name,"source":j.plan.source,"target":j.plan.target,"phase":j.phase,"events":j.events.last(),"guided":j.guide.is_some(),"express":j.express_backup.is_some()}));
        }
        Ok(rows)
    }
}
