use super::planner::Plan;
use crate::{
    cli::Transfer,
    ssh::session::{parent, Session},
};
use anyhow::{Context, Result};

pub fn busy(text: &str, port: u16) -> bool {
    text.lines().any(|line| {
        line.split_whitespace()
            .nth(4)
            .and_then(|s| s.rsplit(':').next())
            .and_then(|s| s.parse::<u16>().ok())
            == Some(port)
    })
}
pub async fn check(src: &Session, dst: &Session, p: &mut Plan) -> Result<()> {
    let id = r#"endpoint=${DOCKER_HOST:-}; if test -z "$endpoint"; then endpoint=$(docker context inspect -f '{{.Endpoints.docker.Host}}' "$(docker context show)");fi;case "$endpoint" in unix:///*);;*)exit 16;;esac; command -v tar >/dev/null; command -v flock >/dev/null; command -v sync >/dev/null;command -v bash >/dev/null; command -v python3 >/dev/null; command -v sha256sum >/dev/null; docker compose version --short >/dev/null; docker info -f '{{.ID}} {{.Architecture}}'"#;
    let a = src.docker_preflight("source Docker preflight", id).await?;
    let b = dst.docker_preflight("target Docker preflight", id).await?;
    let mut aa = a.split_whitespace();
    let mut bb = b.split_whitespace();
    let ia = aa.next().context("source daemon id")?;
    let ib = bb.next().context("target daemon id")?;
    p.target_engine = ib.into();
    p.source_engine = ia.into();
    if ia == ib {
        p.blockers
            .push("source and target refer to the same Docker engine".into())
    }
    if aa.next() != bb.next() {
        p.blockers
            .push("different Docker architectures; validate images/build separately".into())
    }
    let root = src
        .run(
            "verify selected project root",
            r#"cd -- "$1"; pwd -P"#,
            &[&p.project.root],
        )
        .await?;
    if root.trim() != p.project.root {
        p.blockers
            .push("project root uses an indirect/symlinked path".into());
    }
    let links=src.run("check project symlink portability",r#"root=$1; find "$root" -xdev -type l -exec sh -ec 'root=$1;shift;for item do link=$(readlink -- "$item");case "$link" in /*) exit 1;;esac;resolved=$(realpath -e -- "$item");case "$resolved" in "$root"|"$root"/*) ;;*)exit 1;;esac;done' sh "$root" {} +"#,&[&p.project.root]).await;
    if links.is_err() {
        p.blockers.push("project contains an absolute, broken or out-of-project symlink, or could not be fully inspected".into());
    }
    let free = dst
        .run(
            "destination parent/disk",
            r#"test -d "$1"; test -w "$1"; test ! -L "$1"; df -Pk -- "$1" | awk 'END{print $4}'"#,
            &[parent(&p.destination)?],
        )
        .await?;
    p.free_kib = free.trim().parse()?;
    p.estimate.target_free_kib = p.free_kib;
    if p.free_kib < p.size_kib.saturating_mul(3).saturating_add(65536) {
        p.blockers
            .push("insufficient free disk (3× estimated data + 64 MiB staging allowance)".into());
    }
    let src_free = src
        .run(
            "source snapshot staging capacity",
            r#"test -d "$1";test -w "$1"; df -Pk -- "$1"|awk 'END{print $4}'"#,
            &[parent(&p.project.root)?],
        )
        .await?;
    p.estimate.source_free_kib = src_free.trim().parse()?;
    if p.estimate.source_free_kib < p.size_kib.saturating_mul(2).saturating_add(65536) {
        p.blockers.push("insufficient free disk for private source snapshots (2× estimated data + 64 MiB staging allowance)".into());
    }
    let occupied=dst.run("check unused destination",r#"if test -e "$1" || test -L "$1"; then echo yes;fi; docker ps -aq --filter "label=com.docker.compose.project=$2";docker volume ls -q --filter "label=com.docker.compose.project=$2";docker network ls -q --filter "label=com.docker.compose.project=$2""#,&[&p.destination,&p.project.name]).await?;
    if !occupied.trim().is_empty() {
        p.blockers
            .push("destination path or Docker project already exists".into())
    }
    for v in &p.model.volumes {
        if dst
            .run(
                "check volume collision",
                r#"docker volume inspect "$1" >/dev/null 2>&1 && echo exists || :"#,
                &[&v.name],
            )
            .await?
            .trim()
            == "exists"
        {
            p.blockers
                .push(format!("target volume already exists: {}", v.name));
        }
    }
    for n in &p.model.networks {
        if dst
            .run(
                "check network collision",
                r#"docker network inspect "$1" >/dev/null 2>&1 && echo exists || :"#,
                &[n],
            )
            .await?
            .trim()
            == "exists"
        {
            p.blockers
                .push(format!("target network already exists: {n}"));
        }
    }
    let occupied = super::ports::occupied(dst).await?;
    let (remaps, blockers) = super::ports::plan(&p.model, &occupied, p.options.express);
    p.remaps = remaps;
    p.blockers.extend(blockers);
    for m in &p.remaps {
        p.notes.push(format!(
            "{}: {}:{} -> {}:{} (container {}/{}, only host number changes)",
            m.binding.service,
            m.binding.host_ip.as_deref().unwrap_or(""),
            m.binding.published,
            m.binding.host_ip.as_deref().unwrap_or(""),
            m.new_port,
            m.binding.target,
            m.binding.protocol()
        ));
    }
    if !p.remaps.is_empty() {
        p.notes.push("Confirm only if no direct clients/jobs depend on the old loopback port. Public/complex bindings require Advanced. Include the generated ports override in future deployments.".into());
    }
    if p.options.transfer == Transfer::Direct {
        // Do not assume the same alias has the same meaning on the source.
        let result=src.run("check direct rsync route",r#"command -v rsync >/dev/null; ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no -o ConnectTimeout=8 -- "$1" 'command -v rsync >/dev/null && docker info -f "{{.ID}}"' "#,&[&dst.host]).await;
        if !result.is_ok_and(|s| s.trim() == ib) {
            p.notes
                .push("direct SSH/rsync route not verified; falling back to relay tar".into());
            p.options.transfer = Transfer::Relay;
        }
    }
    let from = crate::discovery::compose::version(src).await?;
    let to = crate::discovery::compose::version(dst).await?;
    p.notes.push(format!("Compose source {from}, target {to}. Confirmed apply checks a private config-only probe on target before stopping source; dry-run makes no copies."));
    p.notes.push("Quiesce all external writers before apply. A live pre-copy is not a transactional cutover; final snapshots run after app writers stop.".into());
    if !p.options.databases {
        p.notes
            .push("Database backups disabled: target starts with empty DB storage.".into());
    }
    if !p.options.volumes {
        p.notes.push(
            "AppData transfer disabled: named application volumes on target start empty.".into(),
        );
    }
    Ok(())
}
