//! Friendly local profiles. Only SSH aliases and a destination root; no credentials.
use crate::{config::ssh_config, ssh::session};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::PathBuf,
};

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct Profile {
    pub host: String,
    pub label: String,
    pub root: String,
}
pub struct Profiles {
    path: PathBuf,
    _lock: File,
    pub entries: BTreeMap<String, Profile>,
}
fn name(key: &str) -> Result<()> {
    session::id(key)?;
    if key.len() > 48 {
        bail!("profile name must be at most 48 characters")
    };
    Ok(())
}
impl Profiles {
    pub fn open() -> Result<Self> {
        let dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or(
                PathBuf::from(std::env::var_os("HOME").context("HOME is unset")?).join(".config"),
            )
            .join("dockshift");
        fs::create_dir_all(&dir)?;
        if !fs::symlink_metadata(&dir)?.is_dir() {
            bail!("unsafe profile directory")
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let path = dir.join("profiles.json");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .read(true)
            .write(true)
            .open(dir.join("profiles.lock"))?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            bail!("profile configuration is busy")
        }
        let entries = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(f) => serde_json::from_reader(f)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path,
            _lock: lock,
            entries,
        })
    }
    fn save(&self) -> Result<()> {
        let dir = self.path.parent().context("missing profile directory")?;
        let mut f = tempfile::NamedTempFile::new_in(dir)?;
        f.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        serde_json::to_writer_pretty(f.as_file_mut(), &self.entries)?;
        f.write_all(b"\n")?;
        f.as_file().sync_all()?;
        f.persist(&self.path)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }
    pub fn add(&mut self, key: &str, p: Profile, replace: bool) -> Result<()> {
        name(key)?;
        ssh_config::host(&p.host)?;
        session::absolute(&p.root)?;
        if p.label.len() > 100 || p.label.chars().any(|c| c.is_control()) {
            bail!("invalid profile label")
        }
        if self.entries.contains_key(key) && !replace {
            bail!("profile already exists; use --replace")
        }
        self.entries.insert(key.into(), p);
        self.save()
    }
    pub fn remove(&mut self, key: &str) -> Result<()> {
        name(key)?;
        if self.entries.remove(key).is_none() {
            bail!("unknown profile")
        };
        self.save()
    }
}
pub fn resolve(value: &str) -> Result<Profile> {
    if let Some(key) = value.strip_prefix("profile:") {
        name(key)?;
        let p = Profiles::open()?
            .entries
            .remove(key)
            .context("unknown server profile")?;
        ssh_config::host(&p.host)?;
        session::absolute(&p.root)?;
        Ok(p)
    } else {
        ssh_config::host(value)?;
        Ok(Profile {
            host: value.into(),
            label: String::new(),
            root: "/srv".into(),
        })
    }
}
pub fn choices() -> Result<Vec<String>> {
    let mut list = ssh_config::configured()?;
    list.extend(
        Profiles::open()?
            .entries
            .keys()
            .map(|k| format!("profile:{k}")),
    );
    Ok(list)
}
