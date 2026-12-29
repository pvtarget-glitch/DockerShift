//! Private operator-side directories. Never rely on the caller's umask or chmod
//! pre-existing paths: an earlier release may have created a shared ancestor.
use anyhow::{bail, Context, Result};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Component, Path, PathBuf},
};

pub(crate) fn root() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_STATE_HOME").filter(|p| !p.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => {
            PathBuf::from(std::env::var_os("HOME").context("HOME is unset")?).join(".local/state")
        }
    };
    absolute(&base)?;
    Ok(base.join("dockshift"))
}

fn absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        bail!("local state path must be absolute, without ..; choose a private XDG_STATE_HOME")
    }
    Ok(())
}

fn existing_trusted(path: &Path) -> Result<bool> {
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("inspect local state path {path:?}")),
    };
    let uid = unsafe { libc::geteuid() };
    if !m.is_dir() || (m.uid() != uid && m.uid() != 0) {
        bail!("unsafe local state path {path:?}: not an owned/root directory or is a symlink; choose a private XDG_STATE_HOME")
    }
    // Root-owned sticky temporary roots (e.g. /tmp) cannot have another
    // account replace our owned descendants. Other writable ancestors are
    // unsafe even when their present leaf happens to be private.
    if m.mode() & 0o022 != 0 && !(m.uid() == 0 && m.mode() & 0o1000 != 0) {
        bail!("unsafe local state path {path:?}: group/other writable (mode {:04o}); existing directory was not changed. Verify ownership and permissions or choose a private XDG_STATE_HOME", m.mode() & 0o7777)
    }
    Ok(true)
}

pub(crate) fn trusted_ancestors(path: &Path) -> Result<()> {
    absolute(path)?;
    for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        existing_trusted(part)?;
    }
    Ok(())
}

pub(crate) fn private_dir(path: &Path) -> Result<()> {
    trusted_ancestors(path)?;
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o777 != 0o700
        || fs::canonicalize(path)? != path
    {
        bail!("unsafe local state directory {path:?}: expected an owned, accessible 0700 directory without symlinks; existing directory was not changed")
    }
    Ok(())
}

/// Read-only, including when a directory does not yet exist.
pub(crate) fn check_private(path: &Path) -> Result<()> {
    trusted_ancestors(path)?;
    if existing_trusted(path)? {
        private_dir(path)?;
    }
    Ok(())
}

/// Create missing components with an explicit 0700 mode atomically, starting
/// at the trusted ancestor. Existing trusted readable parents are allowed
/// (including old 0755 DockShift roots), but private leaves must be owned 0700.
pub(crate) fn ensure_private(path: &Path) -> Result<()> {
    trusted_ancestors(path)?;
    for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        if !existing_trusted(part)? {
            match DirBuilder::new().mode(0o700).create(part) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("create private local state path {part:?}"))
                }
            }
            private_dir(part)?;
        }
    }
    private_dir(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn new_components_are_private_and_old_readable_parent_is_not_changed() {
        let d = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(d.path()).unwrap().join("legacy");
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        let path = base.join("state/dockshift/jobs");
        check_private(&path).unwrap();
        assert!(!path.exists());
        ensure_private(&path).unwrap();
        assert_eq!(fs::metadata(&base).unwrap().mode() & 0o777, 0o755);
        for p in [base.join("state"), base.join("state/dockshift"), path] {
            assert_eq!(fs::metadata(p).unwrap().mode() & 0o777, 0o700);
        }
    }

    #[test]
    fn rejects_shared_parent_and_leaf_without_changing_permissions() {
        let d = tempfile::tempdir().unwrap();
        let parent = fs::canonicalize(d.path()).unwrap().join("legacy");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(check_private(&parent.join("jobs")).is_err());
        let err = ensure_private(&parent.join("jobs"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("0775") && err.contains("not changed"));
        assert_eq!(fs::metadata(&parent).unwrap().mode() & 0o777, 0o775);
        assert!(!parent.join("jobs").exists());
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_private(&parent).is_err());
        assert_eq!(fs::metadata(&parent).unwrap().mode() & 0o777, 0o755);
    }

    #[test]
    fn rejects_symlink_before_creating_descendants() {
        let d = tempfile::tempdir().unwrap();
        let parent = fs::canonicalize(d.path()).unwrap();
        let real = parent.join("real");
        fs::create_dir(&real).unwrap();
        let link = parent.join("link");
        symlink(&real, &link).unwrap();
        assert!(ensure_private(&link.join("jobs")).is_err());
        assert!(link.is_symlink() && !real.join("jobs").exists());
    }
}
