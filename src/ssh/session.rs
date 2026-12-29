use crate::{config::ssh_config::host, error::Error};
use anyhow::{bail, Context, Result};
use std::{path::Path, process::Stdio, sync::Arc, time::Duration};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct Session {
    pub host: String,
    socket_dir: Arc<TempDir>,
    pub cancel: CancellationToken,
    guard: Option<String>,
}
pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
pub fn script(body: &str, args: &[&str]) -> String {
    let mut line = format!("sh -eu -c {} dockshift", quote(body));
    for arg in args {
        line.push(' ');
        line.push_str(&quote(arg));
    }
    line
}
impl Session {
    pub fn new(dest: &str, cancel: CancellationToken) -> Result<Self> {
        host(dest)?;
        let dir = tempfile::Builder::new()
            .prefix("dockshift-ssh-")
            .tempdir_in("/tmp")?;
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )?;
        Ok(Self {
            host: dest.into(),
            socket_dir: Arc::new(dir),
            cancel,
            guard: None,
        })
    }
    pub fn uncancelled(&self) -> Self {
        Self {
            cancel: CancellationToken::new(),
            ..self.clone()
        }
    }
    pub fn guarded(&self, stage: &str) -> Self {
        Self {
            guard: Some(format!("{stage}/operation.lock")),
            ..self.clone()
        }
    }
    fn ssh(&self, multiplex: bool) -> Command {
        let mut c = Command::new("ssh");
        c.kill_on_drop(true).args([
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ConnectTimeout=12",
            "-o",
            "ServerAliveInterval=20",
            "-o",
            "ServerAliveCountMax=3",
        ]);
        if multiplex {
            c.args(["-o", "ControlMaster=auto", "-o", "ControlPersist=10m", "-o"])
                .arg(format!(
                    "ControlPath={}/%C",
                    self.socket_dir.path().display()
                ));
        } else {
            // ControlMaster=no alone may still attach to a configured master.
            c.args([
                "-o",
                "ControlMaster=no",
                "-o",
                "ControlPath=none",
                "-o",
                "ControlPersist=no",
            ]);
        }
        c
    }
    pub fn spawn(&self, remote: &str, stdin: Stdio, stdout: Stdio) -> Result<Child> {
        self.spawn_inner(remote, stdin, stdout, true)
    }
    fn spawn_inner(
        &self,
        remote: &str,
        stdin: Stdio,
        stdout: Stdio,
        multiplex: bool,
    ) -> Result<Child> {
        let guarded;
        let command = if let Some(lock) = &self.guard {
            guarded = format!("flock -n {} sh -c {}", quote(lock), quote(remote));
            guarded.as_str()
        } else {
            remote
        };
        self.ssh(multiplex)
            .arg("--")
            .arg(&self.host)
            .arg(command)
            .stdin(stdin)
            .stdout(stdout)
            .stderr(Stdio::null())
            .spawn()
            .context("start system OpenSSH")
    }
    pub async fn run(&self, label: &'static str, body: &str, args: &[&str]) -> Result<String> {
        self.input(label, body, args, &[]).await
    }
    pub async fn input(
        &self,
        label: &'static str,
        body: &str,
        args: &[&str],
        buf: &[u8],
    ) -> Result<String> {
        self.input_inner(label, body, args, buf, true).await
    }
    /// Only the read-only Docker identity/prerequisites probe may try a
    /// second connection on an ambiguous SSH 255. No migration write or
    /// guarded operation is replayed, and host/identity checks stay strict.
    pub(crate) async fn docker_preflight(&self, label: &'static str, body: &str) -> Result<String> {
        match self.run(label, body, &[]).await {
            Err(e)
                if self.guard.is_none()
                    && matches!(e.downcast_ref::<Error>(), Some(Error::SshExit255(..)))
                    && !self.cancel.is_cancelled() =>
            {
                self.input_inner(label, body, &[], &[], false).await.with_context(|| format!("initial SSH exit 255 ({label}); read-only probe on a fresh SSH connection failed"))
            }
            result => result,
        }
    }
    async fn input_inner(
        &self,
        label: &'static str,
        body: &str,
        args: &[&str],
        buf: &[u8],
        multiplex: bool,
    ) -> Result<String> {
        const CAP: u64 = 8 * 1024 * 1024;
        let mut child = self.spawn_inner(
            &script(body, args),
            if buf.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            },
            Stdio::piped(),
            multiplex,
        )?;
        let mut out = child.stdout.take().context("stdout")?.take(CAP + 1);
        let input = child.stdin.take();
        let process = async {
            let tx = async {
                if let Some(mut w) = input {
                    w.write_all(buf).await?;
                    w.shutdown().await?;
                }
                Ok::<_, anyhow::Error>(())
            };
            let rx = async {
                let mut b = Vec::new();
                out.read_to_end(&mut b).await?;
                if b.len() as u64 > CAP {
                    bail!("metadata exceeds 8 MiB")
                }
                Ok::<_, anyhow::Error>(b)
            };
            let (_, b) = tokio::try_join!(tx, rx)?;
            let status = child.wait().await?;
            if status.code() == Some(255) {
                let check = match label {
                    "list compose projects" => "docker compose ls",
                    "source Docker preflight" | "target Docker preflight" => {
                        "docker context show; docker compose version --short; docker info"
                    }
                    _ => "true",
                };
                let detail = if multiplex {
                    ""
                } else {
                    " (fresh connection without multiplexing also failed)"
                };
                return Err(Error::SshExit255(label, format!("{detail}. From your laptop:\nssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ControlMaster=no -o ControlPath=none -- {} {}\nCheck the SSH alias (HostName/Port), network, verified host key and login key/agent.", quote(&self.host),quote(check))).into());
            }
            if status.code() == Some(127)
                && matches!(
                    label,
                    "list compose projects" | "source Docker preflight" | "target Docker preflight"
                )
            {
                bail!("{label} on {}: a required command was not found (127). Check Docker Engine, Compose v2 and the prerequisites on this host.", self.host);
            }
            if !status.success() {
                return Err(Error::Ssh(label, status.to_string()).into());
            }
            String::from_utf8(b).context("non-UTF8 SSH metadata")
        };
        tokio::select! { _=self.cancel.cancelled()=>Err(Error::Cancelled.into()),r=tokio::time::timeout(Duration::from_secs(600),process)=>r.context("SSH command timed out")? }
    }
    pub async fn close(&self) {
        let mut c = self.ssh(true);
        c.args(["-O", "exit", "--"])
            .arg(&self.host)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = tokio::time::timeout(Duration::from_secs(6), c.status()).await;
    }
}
pub fn absolute(s: &str) -> Result<&str> {
    // Paths passed to rsync are also safe in the remote-shell path syntax.
    if s.len() > 1024
        || !s.starts_with('/')
        || s == "/"
        || s.ends_with('/')
        || s.split('/')
            .skip(1)
            .any(|p| p.is_empty() || p == "." || p == ".." || p.starts_with('-'))
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/-_. ".contains(&c))
    {
        bail!("expected a safe, absolute, non-root path")
    }
    Ok(s)
}
pub fn id(s: &str) -> Result<&str> {
    if s.is_empty()
        || s.len() > 128
        || !s.as_bytes()[0].is_ascii_alphanumeric()
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
    {
        bail!("invalid Docker identifier")
    }
    Ok(s)
}
pub fn parent(path: &str) -> Result<&str> {
    Path::new(path)
        .parent()
        .and_then(Path::to_str)
        .context("invalid destination parent")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn read_only_probe_retries_255_but_never_replays_other_commands() {
        // Keep fake SSH and PATH confined to a child test process.
        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("ssh");
        let log = dir.path().join("transport.log");
        fs::write(
            &executable,
            r#"#!/bin/sh
case "$*" in
  *ControlMaster=auto*) connection=normal;;
  *ControlMaster=no*ControlPath=none*ControlPersist=no*) connection=fresh;;
  *) exit 88;;
esac
printf '%s\n' "$connection" >> "$DOCKSHIFT_TEST_PREFLIGHT_LOG"
case "$*" in
  *fixture-probe-ok*) if test "$connection" = fresh; then echo fixture-id; exit 0; fi;;
  *fixture-probe-one*) exit 1;;
esac
echo RAW_SSH_SENTINEL >&2
exit 255
"#,
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ssh::session::tests::read_only_probe_child",
                "--nocapture",
            ])
            .env("DOCKSHIFT_TEST_PREFLIGHT_LOG", &log)
            .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            "normal\nfresh\nnormal\nfresh\nnormal\nnormal\nnormal\n"
        );
    }

    #[tokio::test]
    async fn read_only_probe_child() {
        if std::env::var_os("DOCKSHIFT_TEST_PREFLIGHT_LOG").is_none() {
            return;
        }
        let s = Session::new("target", CancellationToken::new()).unwrap();
        let label = "target Docker preflight";
        assert_eq!(
            s.docker_preflight(label, "fixture-probe-ok")
                .await
                .unwrap()
                .trim(),
            "fixture-id"
        );
        let both = s
            .docker_preflight(label, "fixture-probe-fail")
            .await
            .unwrap_err();
        let msg = format!("{both:#}");
        assert!(msg.contains("initial SSH exit 255 (target Docker preflight)"));
        assert!(msg.contains("fresh connection without multiplexing also failed"));
        assert!(msg.contains("docker info") && !msg.contains("RAW_SSH_SENTINEL"));
        assert!(s
            .docker_preflight(label, "fixture-probe-one")
            .await
            .is_err());
        assert!(s
            .run("fixture mutation", "fixture-mutation", &[])
            .await
            .is_err());
        assert!(s
            .guarded("/fixture/stage")
            .docker_preflight(label, "fixture-probe-fail")
            .await
            .is_err());
    }
}
