use super::database::{detect, Db};
use crate::ssh::session::{absolute, id, Session};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Project {
    pub name: String,
    pub root: String,
    pub files: Vec<String>,
    pub status: String,
}
pub async fn list(s: &Session) -> Result<Vec<Project>> {
    let raw = s
        .run(
            "list compose projects",
            "docker compose ls -a --format json",
            &[],
        )
        .await?;
    let rows: Vec<Value> = serde_json::from_str(&raw).context("invalid Compose project list")?;
    let mut out = Vec::new();
    for row in rows {
        let name = row["Name"].as_str().context("missing project name")?;
        id(name)?;
        let paths = row["ConfigFiles"]
            .as_str()
            .context("missing compose paths")?
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>();
        let first = paths.first().copied().context("empty compose file list")?;
        let root = Path::new(first)
            .parent()
            .and_then(Path::to_str)
            .context("compose path has no parent")?;
        // Keep protected projects visible without permitting reads below their root.
        if root != "/" {
            absolute(root)?;
        }
        let mut files = vec![];
        for p in paths {
            absolute(p)?;
            let relative = Path::new(p)
                .strip_prefix(root)
                .context("compose files outside project root not supported")?
                .to_str()
                .context("invalid path")?;
            files.push(relative.into());
        }
        out.push(Project {
            name: name.into(),
            root: root.into(),
            files,
            status: row["Status"].as_str().unwrap_or("unknown").into(),
        });
    }
    Ok(out)
}
pub fn compose_args(p: &Project, root: &str, tail: &[&str]) -> Vec<String> {
    let mut args = vec![
        "docker".into(),
        "compose".into(),
        "-p".into(),
        p.name.clone(),
        "--project-directory".into(),
        root.into(),
    ];
    for f in &p.files {
        args.extend(["-f".into(), format!("{root}/{f}")]);
    }
    args.extend(tail.iter().map(|s| s.to_string()));
    args
}
pub async fn command(
    s: &Session,
    p: &Project,
    root: &str,
    tail: &[&str],
    label: &'static str,
) -> Result<String> {
    let args = compose_args(p, root, tail);
    let mut argv = vec![root];
    argv.extend(args.iter().map(String::as_str));
    s.run(label, r#"cd -- "$1";shift;exec "$@""#, &argv).await
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum VolumeKind {
    Database,
    AppData,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Volume {
    pub key: String,
    pub name: String,
    pub kind: VolumeKind,
    pub service: String,
    pub mount: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Service {
    pub name: String,
    pub image: String,
    pub db: Option<Db>,
    pub mounts: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Model {
    pub services: Vec<Service>,
    pub volumes: Vec<Volume>,
    pub db_binds: Vec<String>,
    pub ports: Vec<u16>,
    #[serde(default)]
    pub bindings: Vec<crate::engine::ports::Binding>,
    pub warnings: Vec<String>,
    pub networks: Vec<String>,
}
fn entries(v: &Value) -> impl Iterator<Item = (&String, &Value)> {
    v.as_object().into_iter().flat_map(|m| m.iter())
}
pub fn parse(p: &Project, config: &Value) -> Result<Model> {
    let mut volumes: BTreeMap<String, Volume> = BTreeMap::new();
    let mut services = vec![];
    let mut excluded = BTreeSet::new();
    let mut ports = BTreeSet::new();
    let mut bindings = vec![];
    let mut warnings = vec![];
    let mut networks = vec![];
    for (n, v) in entries(&config["networks"]) {
        if v["external"] == true {
            warnings.push(format!("external network {n} requires manual provisioning"));
        }
        let full = v["name"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("{}_{n}", p.name));
        id(&full)?;
        networks.push(full);
    }
    for (name, v) in entries(&config["services"]) {
        id(name)?;
        let image = v["image"].as_str().unwrap_or("(build)");
        let db = detect(image);
        let mut mounts = vec![];
        if v["volumes_from"].is_array()
            || v["devices"].is_array()
            || v["network_mode"].is_string()
            || v["container_name"].is_string()
        {
            warnings.push(format!("{name}: explicit container name, host devices, volumes_from or network_mode unsupported"));
        }
        if v["profiles"].is_array()
            || v["deploy"]["replicas"].as_u64().unwrap_or(1) != 1
            || v["scale"].as_u64().unwrap_or(1) != 1
        {
            warnings.push(format!("{name}: profiles/replicas need a manual plan"));
        }
        for m in v["volumes"].as_array().into_iter().flatten() {
            let dest = m["target"].as_str().context("invalid volume mount")?;
            absolute(dest)?;
            mounts.push(dest.into());
            let known_db_data = match db {
                Some(Db::PostgreSql) => {
                    dest == "/var/lib/postgresql" || dest.starts_with("/var/lib/postgresql/")
                }
                Some(Db::Mysql | Db::MariaDb) => {
                    dest == "/var/lib/mysql" || dest.starts_with("/var/lib/mysql/")
                }
                Some(Db::Mongo) => {
                    dest == "/data" || dest == "/data/db" || dest == "/data/configdb"
                }
                Some(Db::Redis | Db::Valkey) => dest == "/data",
                None => false,
            };
            if db.is_some() && !known_db_data && (m["type"] == "volume" || m["read_only"] != true) {
                warnings.push(format!("{name}: unrecognised database mount at {dest}; separate data and config explicitly"));
            }
            match m["type"].as_str() {
                Some("volume") => {
                    let Some(key) = m["source"].as_str() else {
                        warnings.push(format!("{name}: anonymous volume unsupported"));
                        continue;
                    };
                    let def = &config["volumes"][key];
                    if def["external"] == true
                        || def["driver_opts"].is_object()
                        || def["driver"].as_str().is_some_and(|x| x != "local")
                    {
                        warnings.push(format!("volume {key} has external storage/dependencies"));
                    }
                    let full = def["name"]
                        .as_str()
                        .map(String::from)
                        .unwrap_or_else(|| format!("{}_{key}", p.name));
                    id(&full)?;
                    let kind = if db.is_some() {
                        VolumeKind::Database
                    } else {
                        VolumeKind::AppData
                    };
                    if let Some(prev) = volumes.get(&full) {
                        if prev.kind != kind
                            || (kind == VolumeKind::Database && prev.service != *name)
                        {
                            warnings.push(format!("ambiguous shared DB volume {full}"));
                        }
                    }
                    let record = Volume {
                        key: key.into(),
                        name: full.clone(),
                        kind: kind.clone(),
                        service: name.clone(),
                        mount: dest.into(),
                    };
                    if !volumes.contains_key(&full) || kind == VolumeKind::Database {
                        volumes.insert(full, record);
                    }
                }
                Some("bind") => {
                    let src = m["source"].as_str().context("missing bind source")?;
                    let rel = if Path::new(src).is_absolute() {
                        warnings.push(format!("{name}: absolute bind mounts are not portable"));
                        Path::new(src)
                            .strip_prefix(&p.root)
                            .ok()
                            .and_then(Path::to_str)
                    } else {
                        Some(src.strip_prefix("./").unwrap_or(src))
                    };
                    if let Some(rel) = rel.filter(|r| !r.is_empty()) {
                        if absolute(&format!("/{rel}")).is_err() {
                            warnings.push(format!("{name}: non-portable bind path"));
                        } else if known_db_data {
                            excluded.insert(rel.to_owned());
                        }
                    } else {
                        warnings.push(format!("{name}: bind outside project root"));
                    }
                }
                Some("tmpfs") => {}
                _ => warnings.push(format!("{name}: unsupported volume type")),
            }
        }
        for (index, port) in v["ports"].as_array().into_iter().flatten().enumerate() {
            let published = &port["published"];
            if !published.is_null() {
                if let Some(n) = published
                    .as_str()
                    .and_then(|s| s.parse::<u16>().ok())
                    .or_else(|| published.as_u64().and_then(|x| x.try_into().ok()))
                {
                    if n == 0 {
                        warnings.push(format!("{name}: dynamic port mapping"));
                        continue;
                    }
                    ports.insert(n);
                    let target = port["target"]
                        .as_u64()
                        .and_then(|x| u16::try_from(x).ok())
                        .unwrap_or(0);
                    let host_ip = port["host_ip"].as_str().map(str::to_owned);
                    let protocol = port["protocol"].as_str().map(str::to_owned);
                    let mode = port["mode"].as_str().map(str::to_owned);
                    let simple = port["_simple"].as_bool().unwrap_or_else(|| {
                        port.as_object().is_some_and(|o| {
                            o.keys().all(|k| {
                                matches!(
                                    k.as_str(),
                                    "target" | "published" | "host_ip" | "protocol" | "mode"
                                )
                            })
                        })
                    }) && target != 0
                        && port.get("host_ip").is_none_or(|x| {
                            x.as_str()
                                .is_some_and(|ip| ip.parse::<std::net::IpAddr>().is_ok())
                        })
                        && port
                            .get("protocol")
                            .is_none_or(|x| matches!(x.as_str(), Some("tcp" | "udp" | "sctp")))
                        && port
                            .get("mode")
                            .is_none_or(|x| matches!(x.as_str(), Some("ingress" | "host")));
                    bindings.push(crate::engine::ports::Binding {
                        service: name.into(),
                        index,
                        published: n,
                        target,
                        host_ip,
                        protocol,
                        mode,
                        simple,
                    });
                } else {
                    warnings.push(format!("{name}: dynamic or range port mapping"));
                }
            } else {
                warnings.push(format!(
                    "{name}: dynamic port mapping requires a manual plan"
                ));
            }
        }
        services.push(Service {
            name: name.into(),
            image: image.into(),
            db,
            mounts,
        });
    }
    if services.is_empty() {
        bail!("no services in compose model");
    }
    Ok(Model {
        services,
        volumes: volumes.into_values().collect(),
        db_binds: excluded.into_iter().collect(),
        ports: ports.into_iter().collect(),
        bindings,
        warnings,
        networks,
    })
}
fn comparison_key() -> Result<String> {
    let mut secret = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
    Ok(secret.iter().map(|b| format!("{b:02x}")).collect())
}
pub async fn version(s: &Session) -> Result<String> {
    let v = s
        .run(
            "detect Compose version",
            "docker compose version --short",
            &[],
        )
        .await?;
    let v = v.trim();
    if v.is_empty()
        || v.len() > 80
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+_".contains(&b))
    {
        bail!("invalid Compose version output")
    }
    Ok(v.into())
}

#[derive(Deserialize)]
struct Projection {
    digest: String,
    sections: BTreeMap<String, String>,
    topology: Value,
}
async fn projection(
    s: &Session,
    p: &Project,
    root: &str,
    key: &str,
    remaps: &[crate::engine::ports::Remap],
) -> Result<Projection> {
    let args = compose_args(
        p,
        root,
        &["config", "--format", "json", "--no-path-resolution"],
    );
    let ver = version(s).await?;
    let remaps = serde_json::to_string(remaps)?;
    let mut argv = vec![
        root,
        include_str!("compose_projection.py"),
        &ver,
        key,
        &remaps,
    ];
    argv.extend(args.iter().map(String::as_str));
    let raw = s
        .run(
            "resolve redacted Compose topology (requires python3 on host)",
            r#"cd -- "$1"; shift; exec bash -o pipefail -c 'filter=$1; version=$2; key=$3; remaps=$4; shift 4; "$@" | python3 -I -c "$filter" "$version" "$key" "$remaps"' dockshift "$@""#,
            &argv,
        )
        .await?;
    serde_json::from_str(&raw).context("invalid Compose projection")
}

pub async fn compare(
    src: &Session,
    dst: &Session,
    p: &Project,
    target: &Project,
    dest: &str,
    remaps: &[crate::engine::ports::Remap],
) -> Result<Value> {
    let key = comparison_key()?;
    let a = projection(src, p, &p.root, &key, remaps).await?;
    let b = projection(dst, target, dest, &key, &[]).await?;
    if a.digest != b.digest {
        let sections: BTreeSet<_> = a
            .sections
            .keys()
            .chain(b.sections.keys())
            .filter(|field| a.sections.get(*field) != b.sections.get(*field))
            .collect();
        // Both models contain only fixed groups and service IDs. Limit lengths.
        let names = sections
            .into_iter()
            .take(8)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("; ");
        bail!("resolved Compose configuration differs: {}. Review Compose versions and project-relative configuration on both hosts; no values disclosed", if names.is_empty() { "full model (unclassified settings)" } else { &names });
    }
    Ok(a.topology)
}

pub fn probe_archive(p: &Project) -> String {
    let args = compose_args(
        p,
        &p.root,
        &["config", "--format", "json", "--no-path-resolution"],
    );
    // No script output other than the archive enters the transport. Legacy
    // versions lacking --no-env-resolution use --no-interpolate. The
    // destination's actual config evaluation will reject missing inputs.
    let ctl = r#"root=$1; filter=$2; shift 2; n=$1; shift; cd -- "$root"; exec bash -o pipefail -c 'root=$1; filter=$2; n=$3; shift 3; names=(); while test "$n" -gt 0; do names+=("$1"); shift; n=$((n-1)); done; probe(){ "$@" --no-env-resolution 2>/dev/null || "$@" --no-interpolate 2>/dev/null || printf "{}"; }; probe "$@" | python3 -I -c "$filter" "$root" "${names[@]}"' dockshift "$root" "$filter" "$n" "$@""#;
    let count = p.files.len().to_string();
    let mut argv = vec![p.root.as_str(), include_str!("compose_probe.py"), &count];
    argv.extend(p.files.iter().map(String::as_str));
    argv.extend(args.iter().map(String::as_str));
    crate::ssh::session::script(ctl, &argv)
}
pub async fn model(s: &Session, p: &Project) -> Result<Model> {
    super::scope::check_source(s, &p.root).await?;
    let checked = projection(s, p, &p.root, &comparison_key()?, &[]).await?;
    parse(p, &checked.topology)
}
