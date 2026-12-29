//! Do not walk, size, archive or transfer an entire host/home directory.
use crate::ssh::session::{absolute, Session};
use anyhow::Result;

#[derive(Debug, thiserror::Error)]
#[error("BLOCK: {0}. Put only this Compose project and its intended data in a dedicated directory (for example /srv/my-app), then redeploy it there.")]
pub struct UnsafeRoot(pub &'static str);

pub fn check_path(root: &str) -> Result<()> {
    if root == "/" {
        return Err(UnsafeRoot("the filesystem root is not a project").into());
    }
    absolute(root)?;
    let parts: Vec<_> = root[1..].split('/').collect();
    if parts.len() < 2
        || (parts[0] == "home" && parts.len() == 2)
        || matches!(
            parts[0],
            "etc"
                | "boot"
                | "dev"
                | "proc"
                | "sys"
                | "usr"
                | "run"
                | "lib"
                | "lib32"
                | "lib64"
                | "bin"
                | "sbin"
        )
        || (parts[0] == "var"
            && (parts.len() == 2
                || matches!(parts[1], "log" | "spool" | "cache" | "run" | "backups")))
        || root == "/var/lib/docker"
        || root.starts_with("/var/lib/docker/")
        || root == "/var/lib/containerd"
        || root.starts_with("/var/lib/containerd/")
        || parts
            .iter()
            .any(|v| matches!(*v, ".ssh" | ".gnupg" | ".aws" | ".kube" | ".docker"))
    {
        return Err(UnsafeRoot("shared, home, credential or system directory").into());
    }
    Ok(())
}

// The command never reads key material, prints usernames, or enumerates the
// contents of the source tree. Refuse on an unreadable or unverifiable scope.
const SCOPE: &str = r#"
root=$1
cd -- "$root"
physical=$(pwd -P)
if test "$physical" != "$root"; then printf '%s\n' blocked; exit 0; fi
if test -z "${HOME:-}" || test ! -r /etc/passwd; then exit 1; fi
home=$(cd -- "$HOME" && pwd -P)
case "$home" in "$root"|"$root"/*) printf '%s\n' blocked; exit 0;; esac
for marker in .ssh .gnupg .aws .kube .docker; do
    if test -e "$marker" || test -L "$marker"; then printf '%s\n' blocked; exit 0; fi
done
awk -F: -v root="$root" '$6==root || index($6,root "/")==1 {found=1} END{print found ? "blocked" : "ok"}' /etc/passwd
"#;

pub async fn check_source(src: &Session, root: &str) -> Result<()> {
    check_path(root)?;
    match src
        .run("verify dedicated source directory", SCOPE, &[root])
        .await?
        .trim()
    {
        "ok" => Ok(()),
        _ => Err(UnsafeRoot(
            "the directory is shared, is a home, contains credentials, or has an indirect path",
        )
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, process::Command};

    #[test]
    fn large_or_system_roots_are_not_projects() {
        for root in [
            "/",
            "/root",
            "/home/lab",
            "/etc",
            "/etc/ssh",
            "/srv",
            "/opt",
            "/usr/local",
            "/var/www",
            "/var/lib/docker/volumes",
            "/root/.ssh",
            "/home/lab/.gnupg",
        ] {
            assert!(check_path(root).is_err(), "{root}");
        }
        for root in [
            "/root/lab-project",
            "/srv/lab-project",
            "/opt/lab-project",
            "/home/lab/my-project",
            "/var/www/lab-project",
        ] {
            assert!(check_path(root).is_ok(), "{root}");
        }
    }

    #[test]
    fn a_nonstandard_home_or_credential_marker_blocks_without_reading_it() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let home = base.join("operator-home");
        let project = home.join("app");
        fs::create_dir_all(&project).unwrap();
        let run = |root: &std::path::Path| {
            let result = Command::new("sh")
                .args(["-eu", "-c", SCOPE, "check"])
                .arg(root)
                .env("HOME", &home)
                .output()
                .unwrap();
            assert!(result.status.success());
            String::from_utf8(result.stdout).unwrap()
        };
        assert_eq!(run(&home).trim(), "blocked");
        assert_eq!(run(&base).trim(), "blocked");
        assert_eq!(run(&project).trim(), "ok");
        fs::create_dir(project.join(".ssh")).unwrap();
        fs::write(project.join(".ssh/dummy"), "SYNTHETIC-NOT-A-KEY").unwrap();
        assert_eq!(run(&project).trim(), "blocked");
    }
}
