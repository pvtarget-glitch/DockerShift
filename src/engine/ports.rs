//! Express port remapping changes only the host-side published number.
//! Never change protocol, container port, bind address or exposure.
use crate::{
    discovery::compose::{self, Model, Project},
    ssh::session::Session,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Binding {
    pub service: String,
    pub index: usize,
    pub published: u16,
    pub target: u16,
    pub host_ip: Option<String>,
    pub protocol: Option<String>,
    pub mode: Option<String>,
    // Unknown Compose port fields, dynamic bindings, or invalid address
    // are not reconstructed even if they look innocuous.
    pub simple: bool,
}
impl Binding {
    pub fn protocol(&self) -> &str {
        self.protocol.as_deref().unwrap_or("tcp")
    }
    pub fn loopback(&self) -> bool {
        matches!(self.host_ip.as_deref(), Some("127.0.0.1" | "::1"))
    }
    pub fn remappable(&self) -> bool {
        self.simple
            && self.loopback()
            && self.target != 0
            && self.published != 0
            && matches!(self.protocol(), "tcp" | "udp")
    }
    fn value(&self, port: u16) -> Value {
        let mut v = Map::new();
        v.insert("target".into(), json!(self.target));
        v.insert("published".into(), json!(port.to_string()));
        for (k, x) in [
            ("host_ip", &self.host_ip),
            ("protocol", &self.protocol),
            ("mode", &self.mode),
        ] {
            if let Some(x) = x {
                v.insert(k.into(), json!(x));
            }
        }
        Value::Object(v)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Remap {
    pub binding: Binding,
    pub new_port: u16,
}
pub type Occupied = BTreeSet<(String, u16)>;

pub async fn occupied(s: &Session) -> Result<Occupied> {
    // Includes Docker's actual bindings even if userland-proxy is disabled;
    // no container names, commands, labels or other secrets leave the host.
    let raw = s
        .run(
            "inspect occupied host ports (listeners and Docker bindings)",
            r#"exec python3 -I -c "$1""#,
            &[include_str!("port_inventory.py")],
        )
        .await?;
    let rows: Vec<(String, u16)> = serde_json::from_str(&raw).context("invalid port inventory")?;
    if rows
        .iter()
        .any(|(proto, p)| !matches!(proto.as_str(), "tcp" | "udp" | "sctp") || *p == 0)
    {
        bail!("invalid port inventory");
    }
    Ok(rows.into_iter().collect())
}
fn conflict(used: &Occupied, protocol: &str, port: u16) -> bool {
    used.contains(&(protocol.to_owned(), port))
}
/// Conservative occupancy: any host address on the same transport/number
/// reserves it. Does not rely on free IPv4 coexisting with wildcard/IPv6.
pub fn plan(model: &Model, occupied: &Occupied, remap: bool) -> (Vec<Remap>, Vec<String>) {
    let mut used = occupied.clone();
    let mut blockers = vec![];
    let mut changes = vec![];
    for port in &model.ports {
        if !model.bindings.iter().any(|b| b.published == *port) {
            // Older journals and unresolved topology cannot gain automatic changes.
            if occupied.iter().any(|(_, p)| p == port) {
                blockers.push(format!(
                    "target port {port} is already listening (unsupported binding)"
                ));
            }
        }
    }
    // Reserve all original fixed numbers, not only the ones we change.
    for b in &model.bindings {
        used.insert((b.protocol().to_owned(), b.published));
    }
    for b in &model.bindings {
        if !conflict(occupied, b.protocol(), b.published) {
            continue;
        }
        let whole_service_simple = model
            .bindings
            .iter()
            .filter(|x| x.service == b.service)
            .all(|x| x.simple && x.target != 0 && x.published != 0);
        if !remap || !b.remappable() || !whole_service_simple {
            blockers.push(format!("target port {} ({}/{}) conflicts; direct/public, dynamic or complex bindings require Advanced", b.published,b.service,b.protocol()));
            continue;
        }
        // Every declaration of the service is kept in order via !override.
        // Dynamic/range and duplicate target endpoint lists are unsupported.
        let bindings: Vec<_> = model
            .bindings
            .iter()
            .filter(|x| x.service == b.service)
            .collect();
        if bindings
            .iter()
            .enumerate()
            .any(|(index, x)| x.index != index)
            || bindings
                .iter()
                .filter(|x| x.target == b.target && x.protocol() == b.protocol())
                .count()
                != 1
        {
            blockers.push(format!(
                "{}: ambiguous port declarations; use Advanced",
                b.service
            ));
            continue;
        }
        let Some(new_port) = (20000u16..=59999)
            .find(|p| !model.ports.contains(p) && !conflict(&used, b.protocol(), *p))
        else {
            blockers.push("no free high host port available for safe remap".into());
            continue;
        };
        used.insert((b.protocol().into(), new_port));
        changes.push(Remap {
            binding: b.clone(),
            new_port,
        });
    }
    (changes, blockers)
}
pub fn effective(model: &Model, changes: &[Remap]) -> Vec<u16> {
    if changes.is_empty() {
        return model.ports.clone();
    }
    let mut ports: BTreeSet<_> = model.ports.iter().copied().collect();
    for b in &model.bindings {
        if let Some(m) = changes.iter().find(|m| m.binding == *b) {
            if !model
                .bindings
                .iter()
                .any(|x| x.published == b.published && !changes.iter().any(|m| m.binding == *x))
            {
                ports.remove(&b.published);
            }
            ports.insert(m.new_port);
        }
    }
    ports.into_iter().collect()
}
pub fn validate(model: &Model, changes: &[Remap]) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut goals = BTreeSet::new();
    for m in changes {
        if !model.bindings.contains(&m.binding)
            || !m.binding.remappable()
            || !(20000..=59999).contains(&m.new_port)
            || m.binding.published == m.new_port
            || !seen.insert((&m.binding.service, m.binding.index))
            || !goals.insert((m.binding.protocol(), m.new_port))
            || model.ports.contains(&m.new_port)
        {
            bail!("invalid or ambiguous persisted port remap");
        }
    }
    Ok(())
}
pub fn overlay(model: &Model, changes: &[Remap]) -> Result<String> {
    validate(model, changes)?;
    let mut out = String::from("services:\n");
    let mut groups: BTreeMap<&str, Vec<&Binding>> = BTreeMap::new();
    for b in &model.bindings {
        if changes.iter().any(|m| m.binding.service == b.service) {
            groups.entry(&b.service).or_default().push(b);
        }
    }
    for (name, bindings) in groups {
        if bindings
            .iter()
            .enumerate()
            .any(|(index, x)| x.index != index || !x.simple || x.target == 0 || x.published == 0)
        {
            bail!("cannot reconstruct complex service port list");
        }
        let values = bindings
            .iter()
            .map(|b| {
                b.value(
                    changes
                        .iter()
                        .find(|m| m.binding == **b)
                        .map_or(b.published, |m| m.new_port),
                )
            })
            .collect::<Vec<_>>();
        out.push_str(&format!(
            "  {}:\n    ports: !override {}\n",
            serde_json::to_string(name)?,
            serde_json::to_string(&values)?
        ));
    }
    Ok(out)
}
/// A visible non-Nginx client of an old loopback binding is a blocker.
/// It cannot prove the absence of future/periodic consumers; the single
/// explicit M still requires the operator to fence those.
pub async fn check_source_consumers(
    src: &Session,
    changes: &[Remap],
    web_port: Option<u16>,
) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    let data = serde_json::to_string(
        &changes
            .iter()
            .map(|m| {
                (
                    m.binding.protocol(),
                    m.binding.published,
                    m.binding.host_ip.as_deref(),
                    web_port == Some(m.binding.published),
                )
            })
            .collect::<Vec<_>>(),
    )?;
    src.run("check visible direct clients of remapped loopback ports",
        r#"exec python3 -I -c "$1" "$2""#,&[include_str!("port_consumers.py"),&data]).await
        .context("active direct consumer or ambiguous local socket inventory; use Advanced instead of remapping")?;
    Ok(())
}
pub async fn check_free(s: &Session, model: &Model, changes: &[Remap]) -> Result<()> {
    validate(model, changes)?;
    let used = occupied(s).await?;
    for b in &model.bindings {
        let port = changes
            .iter()
            .find(|m| m.binding == *b)
            .map_or(b.published, |m| m.new_port);
        if conflict(&used, b.protocol(), port) {
            bail!(
                "target port {port}/{} became occupied; no automatic different port chosen",
                b.protocol()
            );
        }
    }
    // Preserve legacy fixed-port collision checking for plans without bindings.
    for p in &model.ports {
        if !model.bindings.iter().any(|b| b.published == *p) && used.iter().any(|(_, n)| n == p) {
            bail!("target port {p} became occupied");
        }
    }
    Ok(())
}
pub async fn install_overlay(
    s: &Session,
    p: &mut Project,
    root: &str,
    filename: &str,
    model: &Model,
    changes: &[Remap],
) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    crate::ssh::session::id(filename.strip_prefix('.').unwrap_or(filename))?;
    let data = overlay(model, changes)?;
    let full = format!("{root}/{filename}");
    // O_EXCL|O_NOFOLLOW also refuses a preexisting symlink in the copied tree.
    s.input(
        "write exclusive persistent Compose port override",
        r#"umask 077;set -C;cat > "$1";test ! -L "$1";chmod 600 "$1""#,
        &[&full],
        data.as_bytes(),
    )
    .await?;
    p.files.push(filename.to_owned());
    Ok(())
}
fn expected_live(p: &super::planner::Plan) -> Vec<(&Binding, u16)> {
    p.model
        .bindings
        .iter()
        .filter_map(|b| {
            if let Some(m) = p.remaps.iter().find(|m| m.binding == *b) {
                Some((b, m.new_port))
            } else if p
                .web
                .as_ref()
                .is_some_and(|w| w.site.source_port == b.published)
            {
                Some((b, b.published))
            } else {
                None
            }
        })
        .collect()
}
async fn binding_on(s: &Session, cid: &str, b: &Binding, port: u16) -> Result<()> {
    let cid = crate::ssh::session::id(cid)?;
    let raw = s
        .run(
            "verify selected exact live host binding",
            r#"docker inspect -f '{{json .NetworkSettings.Ports}}' "$1""#,
            &[cid],
        )
        .await?;
    let v: Value = serde_json::from_str(&raw)?;
    let key = format!("{}/{}", b.target, b.protocol());
    let rows = v[&key]
        .as_array()
        .context("missing selected container port")?;
    if rows.len() != 1
        || rows[0]["HostIp"].as_str() != b.host_ip.as_deref()
        || rows[0]["HostPort"]
            .as_str()
            .and_then(|x| x.parse::<u16>().ok())
            != Some(port)
    {
        bail!(
            "{}: selected live published binding differs from the confirmed model",
            b.service
        );
    }
    Ok(())
}
pub async fn verify_source(s: &Session, p: &super::planner::Plan) -> Result<()> {
    for (b, _) in expected_live(p) {
        let cid = p
            .containers
            .get(&b.service)
            .context("missing selected source port owner")?;
        binding_on(s, cid, b, b.published).await?;
    }
    Ok(())
}
pub async fn verify(
    s: &Session,
    project: &Project,
    root: &str,
    plan: &super::planner::Plan,
) -> Result<()> {
    for (b, port) in expected_live(plan) {
        let cid = compose::command(
            s,
            project,
            root,
            &["ps", "-aq", &b.service],
            "read selected service identity",
        )
        .await?;
        binding_on(s, cid.trim(), b, port).await?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::compose;
    fn model(ports: Value) -> Model {
        compose::parse(
            &Project {
                name: "fixture".into(),
                root: "/srv/fixture".into(),
                files: vec!["compose.yaml".into()],
                status: "running".into(),
            },
            &json!({"services":{"web":{"image":"web:1","ports":ports}}}),
        )
        .unwrap()
    }
    #[test]
    fn remap_preserves_selected_binding_and_transports() {
        let m = model(
            json!([{"target":80,"published":"8080","host_ip":"127.0.0.1","protocol":"tcp","mode":"ingress"},{"target":53,"published":"8080","host_ip":"::1","protocol":"udp","mode":"ingress"},{"target":443,"published":"8443","host_ip":"127.0.0.1","protocol":"tcp","mode":"ingress"}]),
        );
        let occupied = BTreeSet::from([
            ("tcp".into(), 8080),
            ("udp".into(), 8080),
            ("tcp".into(), 20000),
        ]);
        let (r, b) = plan(&m, &occupied, true);
        assert!(b.is_empty());
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].new_port, 20001);
        assert_eq!(r[1].new_port, 20000);
        assert_eq!(effective(&m, &r), [8443, 20000, 20001]);
        let text = overlay(&m, &r).unwrap();
        assert!(text.contains("!override"));
        assert!(text.contains("127.0.0.1"));
        assert!(text.contains("::1"));
        assert!(!text.contains("\"published\":\"8080\""));
        assert!(!plan(&m, &occupied, false).1.is_empty());
    }
    #[test]
    fn refuses_public_and_complex_conflicts() {
        let m =
            model(json!([{"target":80,"published":"8080","host_ip":"0.0.0.0","protocol":"tcp"}]));
        let occupied = BTreeSet::from([("tcp".into(), 8080)]);
        assert!(plan(&m, &occupied, true).0.is_empty());
        assert!(!plan(&m, &occupied, true).1.is_empty());
        let m = model(
            json!([{"target":80,"published":"8080","host_ip":"127.0.0.1","protocol":"tcp","app_protocol":"http"}]),
        );
        assert!(plan(&m, &occupied, true).0.is_empty());
    }
}
