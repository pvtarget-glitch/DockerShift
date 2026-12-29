//! Recover safely only from a completed, frozen set of immutable source snapshots.
use crate::ssh::{
    session::{script, Session},
    transfer::{relay, Receipt},
};
use anyhow::{bail, Context, Result};
use std::path::Path;
pub async fn acquire(s: &Session, root: &str, project: &str, op: &str) -> Result<()> {
    s.run("reserve operation ownership",r#"umask 077; lock="/tmp/dockshift-lock-$2"; mkdir -m700 -- "$lock"; printf '%s\n' "$3" > "$lock/owner"; mkdir -m700 -- "$1"; printf '%s\n' "$3" > "$1/owner"; sync"#,&[root,project,op]).await?;
    Ok(())
}
pub async fn owned(s: &Session, root: &str, project: &str, op: &str) -> Result<()> {
    s.run("reconcile operation ownership",r#"lock="/tmp/dockshift-lock-$2"; test -d "$lock"; test ! -L "$lock"; test "$(cat "$lock/owner")" = "$3"; test -d "$1"; test ! -L "$1"; test "$(cat "$1/owner")" = "$3"; test "$(stat -c %a "$1")" = 700; flock -n "$1/operation.lock" true"#,&[root,project,op]).await?;
    Ok(())
}
pub async fn cleanup(s: &Session, root: &str, project: &str, op: &str) -> Result<()> {
    // Do not touch another operation's lock or an unmarked directory. An
    // interrupted mkdir before owner creation is deliberately manual recovery.
    s.run("release operation storage",r#"lock="/tmp/dockshift-lock-$2"; if test -e "$1" || test -L "$1";then test -d "$1";test ! -L "$1";test "$(cat "$1/owner")" = "$3"; flock -n "$1/operation.lock" true;rm -rf --one-file-system -- "$1";fi; if test -e "$lock" || test -L "$lock";then test -d "$lock";test ! -L "$lock"; owner=$(cat "$lock/owner");if test "$owner" = "$3";then rm -- "$lock/owner";rmdir -- "$lock";fi;fi;sync"#,&[root,project,op]).await?;
    Ok(())
}
pub fn artifact(path: &str) -> Result<&str> {
    let n = Path::new(path)
        .file_name()
        .and_then(|v| v.to_str())
        .context("invalid snapshot filename")?;
    crate::ssh::session::id(n)?;
    if n != path || !n.ends_with(".dump") && !n.ends_with(".tgz") && !n.ends_with(".conf") {
        bail!("invalid artifact basename")
    }
    Ok(n)
}
pub async fn receipt(s: &Session, path: &str, name: &str) -> Result<Receipt> {
    artifact(name)?;
    let v=s.run("hash immutable artifact",r#"test -f "$1";test ! -L "$1"; n=$(stat -c '%s' "$1"); h=$(sha256sum -- "$1");printf '%s %s\n' "$n" "${h%% *}""#,&[path]).await?;
    let fields = v.split_whitespace().collect::<Vec<_>>();
    if fields.len() != 2
        || fields[1].len() != 64
        || !fields[1].bytes().all(|c| c.is_ascii_hexdigit())
    {
        bail!("invalid artifact receipt")
    }
    let bytes = fields[0].parse()?;
    if bytes == 0 {
        bail!("empty artifact")
    }
    Ok(Receipt {
        artifact: name.into(),
        bytes,
        sha256: fields[1].into(),
    })
}
pub async fn assert_receipt(s: &Session, path: &str, expected: &Receipt) -> Result<()> {
    if &receipt(s, path, &expected.artifact).await? != expected {
        bail!("immutable artifact changed: {}", expected.artifact)
    }
    Ok(())
}
pub async fn snapshot(s: &Session, root: &str, name: &str, command: &str) -> Result<Receipt> {
    artifact(name)?;
    let path = format!("{root}/{name}");
    // Interrupted snapshots remain .part; they are never eligible for resume.
    s.run("write private immutable snapshot",r#"umask 077; set -C; test ! -e "$1"; sh -eu -c "$2" dockshift > "$1.part"; sync -f "$1.part"; chmod 400 "$1.part"; mv -- "$1.part" "$1"; sync -f "$1""#,&[&path,command]).await?;
    receipt(s, &path, name).await
}
/// Resume only after independently validating the entire source artifact and any
/// existing target prefix. A mismatched prefix fails closed instead of being mixed.
pub async fn transfer(
    s: &Session,
    t: &Session,
    source: &str,
    target: &str,
    r: &Receipt,
    direct_engine: Option<&str>,
    progress: &(dyn Fn(u64) + Sync),
) -> Result<u64> {
    artifact(&r.artifact)?;
    let from = format!("{source}/{}", r.artifact);
    let to = format!("{target}/{}", r.artifact);
    assert_receipt(s, &from, r).await?;
    let n=t.run("inspect partial snapshot",r#"if test -e "$1" || test -L "$1";then test -f "$1";test ! -L "$1";stat -c %s -- "$1";else printf '0\n';fi"#,&[&to]).await?.trim().parse::<u64>()?;
    if n > r.bytes {
        bail!("target partial snapshot exceeds expected size")
    }
    if n > 0 {
        let prefix = r#"head -c "$2" -- "$1" | sha256sum"#;
        let count = n.to_string();
        let a = s
            .run("hash source prefix", prefix, &[&from, &count])
            .await?;
        let b = t.run("hash target prefix", prefix, &[&to, &count]).await?;
        if a != b {
            bail!("target partial snapshot checksum mismatch: {}", r.artifact)
        }
    }
    if n < r.bytes {
        progress(n);
        if let Some(target_engine) = direct_engine {
            // The alias is resolved on the source again immediately before the copy.
            s.run("resume direct snapshot",r#"test "$(ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no -- "$2" 'docker info -f "{{.ID}}"')" = "$4"; rsync -stc --chmod=F600 --append-verify -e 'ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no' --rsync-path="$5" -- "$1" "$2:$3""#,&[&from,&t.host,&to,target_engine,&format!("flock -n {} rsync",crate::ssh::session::quote(&format!("{target}/operation.lock")))]).await?;
        } else {
            let offset = (n + 1).to_string();
            let cmd = script(r#"exec tail -c "+$2" -- "$1""#, &[&from, &offset]);
            let sink = script(
                r#"umask 077; test ! -L "$1"; if test -e "$1";then test "$(stat -c %s "$1")" = "$2";else test "$2" = 0;fi; cat >> "$1";sync -f "$1""#,
                &[&to, &n.to_string()],
            );
            relay(s, &cmd, t, &sink, &r.artifact, &|bytes| progress(bytes + n)).await?;
        }
    }
    assert_receipt(s, &from, r).await?;
    assert_receipt(t, &to, r).await?;
    progress(r.bytes);
    Ok(n)
}
