use crate::{
    discovery::compose::{command, Project},
    error::Error,
    ssh::session::Session,
};
use anyhow::Result;
use std::time::Duration;
pub async fn verify(s: &Session, p: &Project, path: &str, services: &[String]) -> Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let mut consecutive = 0;
    loop {
        let mut ok = true;
        for svc in services {
            let ids = command(s, p, path, &["ps", "-aq", svc], "verify service identity").await?;
            let id = ids.trim();
            if id.is_empty() || id.contains('\n') {
                ok = false;
                break;
            }
            let status=s.run("verify service readiness",r#"docker inspect -f '{{.State.Status}} {{.RestartCount}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1""#,&[id]).await?;
            if !matches!(status.trim(), "running 0 healthy" | "running 0 none") {
                ok = false;
                break;
            }
        }
        if ok {
            consecutive += 1;
            if consecutive >= 2 {
                return Ok(());
            }
        } else {
            consecutive = 0
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::Verification(
                "containers failed running/healthy/restart checks".into(),
            )
            .into());
        }
        tokio::select! {_=s.cancel.cancelled()=>return Err(Error::Cancelled.into()),_=tokio::time::sleep(Duration::from_secs(2))=>{}}
    }
}

/// Report actual engine-published ports, not a prediction from compose.yaml.
pub async fn published_ports(
    s: &Session,
    p: &Project,
    path: &str,
    services: &[String],
) -> Result<Vec<u16>> {
    let mut ports = std::collections::BTreeSet::new();
    for svc in services {
        let ids = command(
            s,
            p,
            path,
            &["ps", "-aq", svc],
            "read verified service identity",
        )
        .await?;
        let id = crate::ssh::session::id(ids.trim())?;
        let raw = s
            .run(
                "read target published ports",
                r#"docker inspect -f '{{json .NetworkSettings.Ports}}' "$1""#,
                &[id],
            )
            .await?;
        let data: serde_json::Value = serde_json::from_str(&raw)?;
        ports.extend(port_bindings(&data));
    }
    Ok(ports.into_iter().collect())
}
pub fn port_bindings(value: &serde_json::Value) -> Vec<u16> {
    value
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(|v| v.as_array())
        .flatten()
        .filter_map(|b| b["HostPort"].as_str()?.parse().ok())
        .collect()
}
