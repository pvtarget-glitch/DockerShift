use crate::{
    cli::{Mode, Transfer},
    discovery::{
        compose::{self, Model, Project},
        database::Db,
        proxy,
    },
    ssh::session::{absolute, id, Session},
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Options {
    #[serde(default = "default_bandwidth")]
    pub bandwidth_mib: u32,
    #[serde(default)]
    pub express: bool,
    pub copy_files: bool,
    pub databases: bool,
    pub volumes: bool,
    pub proxy: bool,
    pub restart_source: bool,
    pub mode: Mode,
    pub transfer: Transfer,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            bandwidth_mib: default_bandwidth(),
            express: false,
            copy_files: true,
            databases: true,
            volumes: true,
            proxy: false,
            restart_source: false,
            mode: Mode::Cold,
            transfer: Transfer::Relay,
        }
    }
}
fn default_bandwidth() -> u32 {
    10
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Estimate {
    pub project_files_kib: u64,
    pub database_storage_kib: u64,
    pub app_volume_kib: u64,
    pub source_free_kib: u64,
    pub target_free_kib: u64,
    pub transfer_model_kib: u64,
    pub transfer_seconds: u64,
}
impl Estimate {
    pub fn calculate(&mut self, options: &Options) {
        let final_kib = self
            .project_files_kib
            .saturating_add(if options.databases {
                self.database_storage_kib
            } else {
                0
            })
            .saturating_add(if options.volumes {
                self.app_volume_kib
            } else {
                0
            });
        let warm = if options.mode == Mode::Hot {
            self.project_files_kib.saturating_add(if options.databases {
                self.database_storage_kib
            } else {
                0
            })
        } else {
            0
        };
        self.transfer_model_kib = final_kib.saturating_add(warm);
        let speed = (options.bandwidth_mib.max(1) as u64) * 1024;
        self.transfer_seconds = self.transfer_model_kib.saturating_add(speed - 1) / speed;
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Plan {
    pub project: Project,
    pub source: String,
    pub target: String,
    pub destination: String,
    pub model: Model,
    pub options: Options,
    pub containers: BTreeMap<String, String>,
    pub sqlite: Vec<String>,
    pub proxies: Vec<proxy::ProxyFile>,
    pub size_kib: u64,
    #[serde(default)]
    pub estimate: Estimate,
    pub free_kib: u64,
    pub target_engine: String,
    pub source_engine: String,
    pub notes: Vec<String>,
    pub blockers: Vec<String>,
    #[serde(default)]
    pub remaps: Vec<super::ports::Remap>,
    #[serde(default)]
    pub web: Option<super::web::WebPlan>,
}
pub async fn build(
    src: &Session,
    dst: &Session,
    p: Project,
    destination: String,
    opt: Options,
) -> Result<Plan> {
    absolute(&destination)?;
    id(&p.name)?;
    if src.host == dst.host {
        bail!("choose two different Docker servers")
    }
    let model = compose::model(src, &p).await?;
    let mut blockers = model.warnings.clone();
    let mut containers: BTreeMap<String, String> = BTreeMap::new();
    let mut db_mounts = Vec::new();
    if !opt.copy_files {
        blockers.push(
            "A fresh destination needs the project files. Existing targets are never overwritten."
                .into(),
        );
    }
    for service in &model.services {
        let cid = compose::command(
            src,
            &p,
            &p.root,
            &["ps", "-aq", &service.name],
            "resolve service container",
        )
        .await?;
        let cid = cid.trim();
        if cid.len() < 12 || !cid.bytes().all(|c| c.is_ascii_hexdigit()) {
            blockers.push(format!("{}: expected one existing container", service.name));
            continue;
        }
        let state = src
            .run(
                "read service state",
                r#"docker inspect -f '{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$1""#,
                &[cid],
            )
            .await?;
        let expected_root = p.root.as_str();
        let healthy = state
            .trim()
            .strip_prefix("true healthy ")
            .or_else(|| state.trim().strip_prefix("true none "));
        if healthy != Some(expected_root) {
            blockers.push(format!(
                "{} is not ready or has a different working directory; check the source project",
                service.name
            ));
        }
        let mount_json = src
            .run(
                "check runtime persistence layout",
                r#"docker inspect -f '{{json .Mounts}}' "$1""#,
                &[cid],
            )
            .await?;
        let running_mounts: Vec<serde_json::Value> = serde_json::from_str(&mount_json)?;
        for m in running_mounts {
            if m["Type"] != "volume" && m["Type"] != "bind" {
                continue;
            }
            let dest = m["Destination"]
                .as_str()
                .context("missing live mount path")?;
            // MongoDB's official image declares an extra /data/configdb volume.
            // Standalone mongodump covers its logical DBs; sharded deployments aren't supported.
            let logical = service.db == Some(Db::Mongo) && dest == "/data/configdb";
            if !service.mounts.iter().any(|d| d == dest)
                && !logical
                && !dest.starts_with("/run/secrets/")
            {
                blockers.push(format!(
                    "{}: undeclared runtime storage at {dest}; declare an explicit mount",
                    service.name
                ));
            }
        }
        containers.insert(service.name.clone(), cid.into());
        if opt.databases
            && healthy == Some(expected_root)
            && matches!(service.db, Some(Db::Redis | Db::Valkey))
        {
            if let Some(reason) = crate::discovery::redis::blocker(src, cid).await? {
                blockers.push(format!("{}: {reason}", service.name));
            }
        }
        if let Some(db) = service.db {
            db_mounts.extend(service.mounts.iter().map(|m| (cid.to_owned(), m.clone())));
            if matches!(db, Db::Redis | Db::Valkey) && !service.mounts.iter().any(|m| m == "/data")
            {
                blockers.push(format!(
                    "{}: Redis RDB restore requires /data",
                    service.name
                ));
            }
        }
    }
    let proxy = if opt.proxy {
        proxy::candidates(src, &model.ports).await?
    } else {
        vec![]
    };
    let size = src
        .run(
            "estimate project size",
            r#"du -sk -- "$1" | awk 'NR==1 {print $1}'"#,
            &[&p.root],
        )
        .await?;
    let mut size_kib: u64 = size.trim().parse().context("project size unavailable")?;
    let mut estimate = Estimate {
        project_files_kib: size_kib,
        ..Default::default()
    };
    let mounts = db_mounts
        .into_iter()
        .map(|(id, path)| (id, path, true))
        .chain(
            model
                .volumes
                .iter()
                .filter(|v| v.kind == compose::VolumeKind::AppData)
                .filter_map(|v| {
                    containers
                        .get(&v.service)
                        .map(|id| (id.clone(), v.mount.clone(), false))
                }),
        );
    for (cid, path, is_database) in mounts {
        let out = src
            .run(
                "estimate Docker data size",
                r#"docker exec "$1" du -sk -- "$2""#,
                &[&cid, &path],
            )
            .await;
        match out
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse::<u64>().ok())
        {
            Some(n) => {
                size_kib = size_kib.saturating_add(n);
                if is_database {
                    estimate.database_storage_kib = estimate.database_storage_kib.saturating_add(n)
                } else {
                    estimate.app_volume_kib = estimate.app_volume_kib.saturating_add(n)
                }
            }
            None => blockers.push(format!(
                "cannot size mount {path} (du/read access required)"
            )),
        }
    }
    estimate.calculate(&opt);
    let sqlite=src.run("locate SQLite candidates",r#"cd -- "$1"; find . -xdev -type f \( -name '*.sqlite' -o -name '*.sqlite3' -o -name '*.db' \) -print"#,&[&p.root]).await?.lines().map(String::from).collect();
    let mut plan = Plan {
        project: p,
        source: src.host.clone(),
        target: dst.host.clone(),
        destination,
        options: opt,
        model,
        containers,
        proxies: proxy,
        sqlite,
        size_kib,
        estimate,
        free_kib: 0,
        target_engine: String::new(),
        source_engine: String::new(),
        notes: vec![],
        blockers,
        remaps: vec![],
        web: None,
    };
    super::preflight::check(src, dst, &mut plan).await?;
    super::web::discover(src, dst, &mut plan).await?;
    if plan.blockers.is_empty() && (!plan.remaps.is_empty() || plan.web.is_some()) {
        if let Err(e) = super::ports::verify_source(src, &plan).await {
            plan.blockers.push(e.to_string());
        }
    }
    if plan.blockers.is_empty() && !plan.remaps.is_empty() {
        if let Err(e) = super::ports::check_source_consumers(
            src,
            &plan.remaps,
            plan.web.as_ref().map(|w| w.site.source_port),
        )
        .await
        {
            plan.blockers.push(e.to_string());
        }
    }
    Ok(plan)
}
