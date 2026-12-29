//! Durable, operator-attested cutover checklist. Never contacts DNS, ACME,
//! webhooks or arbitrary HTTP endpoints; TLS proof is deliberately entered
//! from the operator's own curl checks. No external mutation is implemented.
use super::{
    executor::{self, Notify},
    journal::{Journal, Phase, Store},
    planner::{self, Plan},
};
use crate::ssh::session::Session;
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::{fmt::Write as _, net::IpAddr};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Site {
    pub domain: String,
    pub address: IpAddr,
    pub upstream: u16,
    pub cname: Option<String>,
}

fn domain(s: &str) -> Result<String> {
    let v = s.to_ascii_lowercase();
    if v.starts_with("*.") || crate::discovery::proxy::domains(&v) != vec![v.clone()] {
        bail!("enter an exact DNS hostname, not a URL, wildcard or shell expression")
    }
    Ok(v)
}

impl Site {
    pub fn parse(s: &str) -> Result<Self> {
        let fields: Vec<_> = s.split(',').collect();
        if !(3..=4).contains(&fields.len()) {
            bail!("site format: HOST,IP,UPSTREAM-PORT[,CNAME-DESTINATION]")
        }
        let address: IpAddr = fields[1]
            .parse()
            .context("expected a literal target IP address")?;
        if address.is_unspecified() || address.is_multicast() {
            bail!("expected a unicast target address")
        }
        let upstream: u16 = fields[2].parse().context("invalid upstream port")?;
        if upstream == 0 {
            bail!("invalid upstream port")
        }
        let host = domain(fields[0])?;
        let cname = fields.get(3).map(|s| domain(s)).transpose()?;
        if cname.as_ref() == Some(&host) {
            bail!("CNAME cannot refer to itself")
        }
        Ok(Self {
            domain: host,
            address,
            upstream,
            cname,
        })
    }

    pub fn instruction(&self, direct: bool) -> String {
        let resolve = if self.address.is_ipv6() {
            format!("[{}]", self.address)
        } else {
            self.address.to_string()
        };
        format!("curl --noproxy '*' --proto '=https' --connect-timeout 8 --max-time 30 --fail --silent --show-error --output /dev/null {}--write-out '{} %{{remote_ip}} %{{ssl_verify_result}} %{{http_code}}\\n' 'https://{}/'",
            if direct { format!("--resolve '{}:443:{resolve}' ", self.domain) } else {String::new()},
            self.domain, self.domain)
    }
    fn dns_instruction(&self) -> String {
        let rr = if self.address.is_ipv4() { "A" } else { "AAAA" };
        if let Some(cname) = &self.cname {
            format!(
                "{} CNAME {} (effective {rr} must be {})",
                self.domain, cname, self.address
            )
        } else {
            format!("{} {rr} {}", self.domain, self.address)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Step {
    Backup,
    Dependencies,
    Fence,
    Application,
    Proxy,
    OriginTls,
    Dns,
    PublicTls,
    Final,
}
impl Step {
    pub fn key(self) -> &'static str {
        match self {
            Self::Backup => "backup",
            Self::Dependencies => "dependencies",
            Self::Fence => "fence",
            Self::Application => "application",
            Self::Proxy => "proxy",
            Self::OriginTls => "origin-tls",
            Self::Dns => "dns",
            Self::PublicTls => "public-tls",
            Self::Final => "final",
        }
    }
    fn is_pre(self) -> bool {
        matches!(self, Self::Backup | Self::Dependencies | Self::Fence)
    }
    pub fn tls(self) -> bool {
        matches!(self, Self::OriginTls | Self::PublicTls)
    }
    pub fn title(self) -> &'static str {
        match self {
            Self::Backup => "Independent backup and restore test",
            Self::Dependencies => "Dependencies / network / ingress review",
            Self::Fence => "Fence writers and stop external deployment jobs",
            Self::Application => "Application and data acceptance (target)",
            Self::Proxy => "Install only this site's proxy; issue/verify certificate",
            Self::OriginTls => "HTTPS to expected new address before changing DNS",
            Self::Dns => "Manual DNS change and propagation verification",
            Self::PublicTls => "Public DNS and HTTPS acceptance",
            Self::Final => "Final checks; target is sole writer",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Confirmation {
    pub step: Step,
    pub utc: String,
    // No arbitrary text or secrets. TLS evidence is normalized hostname,
    // IP, certificate verification result and HTTP status only.
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Guide {
    pub schema: u32,
    pub no_web: bool,
    pub sites: Vec<Site>,
    pub confirmations: Vec<Confirmation>,
    pub apply_started: bool,
    #[serde(default)]
    pub target_start_attempted: bool,
}

impl Guide {
    pub fn new(plan: &Plan, no_web: bool, sites: Vec<Site>) -> Result<Self> {
        if no_web != sites.is_empty() || sites.len() > 16 {
            bail!("explicitly choose no-web or supply 1–16 web endpoints")
        }
        if !plan.blockers.is_empty() {
            bail!("resolve preflight blockers before saving guided plan")
        }
        if !plan.options.copy_files
            || !plan.options.databases
            || !plan.options.volumes
            || plan.options.restart_source
        {
            bail!("guided cutover requires all data and source stays stopped")
        }
        for (i, s) in sites.iter().enumerate() {
            let shape = format!(
                "{},{},{}{}",
                s.domain,
                s.address,
                s.upstream,
                s.cname
                    .as_ref()
                    .map(|n| format!(",{n}"))
                    .unwrap_or_default()
            );
            if Site::parse(&shape)? != *s {
                bail!("invalid persisted site definition")
            }
            if !plan.model.ports.contains(&s.upstream) {
                bail!(
                    "{} upstream port {} is not published by the selected project",
                    s.domain,
                    s.upstream
                )
            }
            if sites[..i].iter().any(|other| {
                other.domain == s.domain
                    && (other.address == s.address
                        || other.upstream != s.upstream
                        || other.cname != s.cname)
            }) {
                bail!("duplicate or conflicting site definition")
            }
        }
        Ok(Self {
            schema: 1,
            no_web,
            sites,
            confirmations: vec![],
            apply_started: false,
            target_start_attempted: false,
        })
    }

    pub fn steps(&self) -> Vec<Step> {
        let mut v = vec![
            Step::Backup,
            Step::Dependencies,
            Step::Fence,
            Step::Application,
        ];
        if !self.no_web {
            v.extend([Step::Proxy, Step::OriginTls, Step::Dns, Step::PublicTls]);
        }
        v.push(Step::Final);
        v
    }

    pub fn check(&self, plan: &Plan) -> Result<()> {
        Self::new(plan, self.no_web, self.sites.clone())?;
        if self.schema != 1
            || !self
                .confirmations
                .iter()
                .map(|c| c.step)
                .eq(self.steps().into_iter().take(self.confirmations.len()))
            || (self.confirmations.iter().any(|c| !c.step.is_pre()) && !self.apply_started)
        {
            bail!("invalid cutover journal")
        }
        Ok(())
    }

    pub fn next(&self) -> Option<Step> {
        self.steps().get(self.confirmations.len()).copied()
    }
    pub fn ready(&self) -> bool {
        self.next() == Some(Step::Application) && !self.apply_started
    }

    fn tls_evidence(&self, lines: &[String]) -> Result<Vec<String>> {
        if lines.len() != self.sites.len() {
            bail!("one successful curl line required for every planned domain/address")
        }
        let mut normalized = Vec::new();
        for line in lines {
            let f: Vec<_> = line.split_whitespace().collect();
            if f.len() != 4 || f[2] != "0" {
                bail!("expected HOST IP 0 HTTP-STATUS from a successful verified TLS request")
            }
            let ip: IpAddr = f[1].parse().context("invalid TLS peer IP")?;
            let http: u16 = f[3].parse().context("invalid TLS HTTP status")?;
            if !self
                .sites
                .iter()
                .any(|s| s.domain == f[0] && s.address == ip)
                || !(200..400).contains(&http)
            {
                bail!("TLS receipt does not match planned hostname/address or HTTP request was unsuccessful")
            }
            let row = format!("{} {ip} 0 {http}", f[0]);
            if normalized.iter().any(|x: &String| {
                x.split_whitespace()
                    .take(2)
                    .eq(row.split_whitespace().take(2))
            }) {
                bail!("duplicate TLS receipt")
            }
            normalized.push(row);
        }
        Ok(normalized)
    }

    pub fn instructions(&self, step: Step) -> String {
        let mut s = String::new();
        match step {
            Step::Backup=>s.push_str("Make a separate offline/remote backup of project files, database(s), volumes and credentials. Test restoration on a disposable instance. Record the original service versions and rollback plan outside DockShift. Confirm only when the backup is usable; snapshots created by migration are not this backup."),
            Step::Dependencies=> {
                s.push_str("Review both SSH hosts and preflight; image registry/build availability, firewall rules, storage, external databases/jobs, OAuth callback origins, webhooks, allowlists and IP-dependent credentials. Check all relative/absolute paths and project content for unrelated secrets, TLS private keys or backups. Review source routing independently; absence of a match does not prove no website. Record old A/AAAA/CNAME records and TTL; lower TTL in advance if needed, allow old TTL to expire before cutover. No automatic DNS or proxy modifications.");
                if self.no_web {s.push_str("\nNO-WEB explicitly selected: no public domain/HTTPS change. For bots, check gateway permissions, token, outbound network, Telegram/Discord webhooks and allowlists; don't paste credentials.");}
                for site in &self.sites {let _=writeln!(s,"\n{}; new upstream port {}",site.dns_instruction(),site.upstream);}
            }
            Step::Fence=>s.push_str("Pause external jobs, auto-deploys, webhook ingress and all independent DB writers. Keep external traffic fenced during target startup/testing, including bot events/clients if they can write. DockShift starts the target; source stays stopped. If you cannot fence inputs or control writes, pause here and plan an app-specific maintenance window. Never enable two writable instances."),
            Step::Application=>s.push_str("Engine has restored and verified containers/ports, NOT business data. Keep old source stopped and ingress fenced. Check target records/counts, recent data, attachments, login, critical transactions without production writes; for a bot check permissions, connection and a controlled test event. Confirm only after application checks succeed; failed tests need investigation, not automatic DNS switch."),
            Step::Proxy=>{
                s.push_str("On target, install only the intended site in Nginx or Caddy. Review existing shared configs and conflicts manually; bind intended upstream, check firewall, validate configuration (nginx -t / caddy validate), reload only after successful validation. Issue a new trusted certificate using an operator-approved method. For HTTPS before DNS switch use DNS-01 or an already validated certificate at target; HTTP-01 normally needs DNS pointing at target. Do not copy private keys or disable certificate checks. Keep traffic fenced; no automatic file installation, certificate issue, or DNS edit.");
                for site in &self.sites {let _=writeln!(s,"\n{} -> intended local upstream :{}",site.domain,site.upstream);}
            }
            Step::OriginTls|Step::PublicTls=>{
                if step==Step::OriginTls {s.push_str("Run these read-only commands yourself before DNS change. No redirects followed, default trust store, explicit new address; confirm the correct app separately. Paste only successful receipt lines (domain, peer IP, TLS verify result 0, HTTP 2xx/3xx), never response bodies or tokens.\n");}
                else {s.push_str("After DNS propagation, run these normally resolving HTTPS checks from an independent network. Peer must be an approved address. For multiple addresses test each address and resolve records independently. CDN/proxy addressing outside the approved plan requires a separate manual cutover review, not a fake receipt.\n");}
                for site in &self.sites {let _=writeln!(s,"{}",site.instruction(step==Step::OriginTls));}
            }
            Step::Dns=>{
                s.push_str("Only now change intended records in the DNS provider yourself. Verify authoritative DNS AND independent public resolvers; remove stale A/AAAA that still route traffic to old host and confirm CNAME effective addresses. A low TTL is not instant propagation; old caches may persist. Keep source stopped. Verify each approved record:\n");
                for site in &self.sites {let _=writeln!(s,"{}",site.dns_instruction());}
            }
            Step::Final=>s.push_str("Confirm target service health and acceptance, correct DNS/HTTPS if applicable, outbound integrations, and target-only writes; enable intended ingress/jobs on target only and monitor. Keep source and backup for recovery. After any target writes, never simply restart old source or roll back DNS: fence both, reconcile new writes or restore a fresh target backup, then switch manually. DockShift does not guarantee application consistency."),
        }
        s
    }
}

pub fn prepare(plan: &Plan, no_web: bool, sites: Vec<Site>) -> Result<String> {
    let guide = Guide::new(plan, no_web, sites)?;
    let (_, j) = Store::create_guided(plan, guide)?;
    Ok(j.id)
}

pub fn confirm(store: &Store, j: &mut Journal, step: Step, evidence: &[String]) -> Result<()> {
    let g = j.guide.as_mut().context("not a guided operation")?;
    g.check(&j.plan)?;
    if g.next() != Some(step) {
        bail!("unexpected checkpoint; inspect current next step")
    }
    if step.is_pre() {
        if j.phase != Phase::Preparing || g.apply_started {
            bail!("preparation has ended")
        }
    } else if j.phase != Phase::Committed || j.summary.as_ref().is_none_or(|s| s.source_running) {
        bail!("data migration not verified committed with source stopped; inspect recovery first")
    }
    let evidence = if step.tls() {
        g.tls_evidence(evidence)?
    } else {
        if !evidence.is_empty() {
            bail!("only TLS checkpoints accept receipt lines")
        }
        vec!["operator attested all listed checks after observing results".into()]
    };
    g.confirmations.push(Confirmation {
        step,
        utc: jiff::Timestamp::now().to_string(),
        evidence,
    });
    store.save(j)
}

pub async fn apply(
    src: &Session,
    dst: &Session,
    store: &Store,
    j: &mut Journal,
    notify: Notify<'_>,
) -> Result<executor::Summary> {
    let g = j.guide.as_ref().context("not a guided operation")?;
    g.check(&j.plan)?;
    if j.phase != Phase::Preparing || !g.ready() {
        bail!("guided plan already started or required prep confirmations missing")
    }
    // Refresh all read-only preflight data immediately before acquiring remote locks.
    let latest = planner::build(
        src,
        dst,
        j.plan.project.clone(),
        j.plan.destination.clone(),
        j.plan.options.clone(),
    )
    .await?;
    if !latest.blockers.is_empty() {
        bail!("new preflight blockers: {}", latest.blockers.join("; "))
    }
    if latest.source_engine != j.plan.source_engine
        || latest.target_engine != j.plan.target_engine
        || latest.containers != j.plan.containers
        || serde_json::to_value(&latest.model)? != serde_json::to_value(&j.plan.model)?
        || serde_json::to_value(&latest.proxies)? != serde_json::to_value(&j.plan.proxies)?
    {
        bail!("source topology/identity or proxy review changed; prepare a new plan and repeat confirmations")
    }
    j.plan = latest;
    j.guide.as_mut().context("not guided")?.apply_started = true;
    store.save(j)?;
    executor::execute_prepared(src, dst, store, j, notify).await
}

pub fn describe(j: &Journal) -> Result<String> {
    let g = j.guide.as_ref().context("not a guided operation")?;
    g.check(&j.plan)?;
    let mut s = format!(
        "CUTOVER WIZARD | {}\n{}: {} -> {}\nSource: {} | Target path: {}\nMode: {:?} / {}\n",
        j.id,
        j.plan.project.name,
        j.plan.source,
        j.plan.target,
        j.plan.project.root,
        j.plan.destination,
        j.phase,
        if g.no_web { "NO-WEB" } else { "WEB" }
    );
    if let Some(step) = g.next() {
        let _ = writeln!(s, "NEXT: {} ({})", step.key(), step.title());
        if g.ready() && j.phase == Phase::Preparing {
            s.push_str(
                "READY: M or wizard apply --yes starts migration. Source will be stopped.\n",
            );
        } else if g.apply_started && j.phase != Phase::Committed {
            if g.target_start_attempted {
                s.push_str("TARGET STARTUP MAY HAVE ACCEPTED WRITES. Destructive rollback refused; reconcile data manually.\n");
            } else {
                s.push_str("MIGRATION NOT ACCEPTED. Use jobs/recover with this ID; do not start a second operation.\n");
            }
        } else if step.is_pre() || j.phase == Phase::Committed {
            let _ = writeln!(
                s,
                "\nNEXT MANUAL CHECK (C only after evidence):\n{}\n",
                g.instructions(step)
            );
        }
    } else {
        s.push_str("CUTOVER CHECKLIST COMPLETE (operator attestation, not automatic external verification). Keep backups and monitor target.\n");
    }
    let _ = writeln!(
        s,
        "[CHECKED by preflight] two Docker engines; selected root; disk / port / collision checks"
    );
    for v in &j.plan.model.services {
        let _ = writeln!(s, "Service {} ({:?})", v.name, v.db);
    }
    let _ = writeln!(
        s,
        "App/DB volumes: {} | published ports: {:?} | matched proxy metadata: {}",
        j.plan.model.volumes.len(),
        j.plan.model.ports,
        j.plan.proxies.len()
    );
    for p in &j.plan.proxies {
        let _ = writeln!(s, "REVIEW ONLY: {} [{}]", p.path, p.domains.join(", "));
    }
    let _ = writeln!(
        s,
        "DNS/HTTPS is manual. No config, key or certificate copied by guided proxy review."
    );
    for step in g.steps() {
        if step == Step::Application {
            let _ = writeln!(
                s,
                "[{}] Data move/restore/start (engine; not business acceptance)",
                if j.phase == Phase::Committed {
                    "VERIFIED"
                } else if g.apply_started {
                    "STARTED/INCOMPLETE"
                } else {
                    "WAIT"
                }
            );
        }
        let status = if g.confirmations.iter().any(|x| x.step == step) {
            "ATTESTED"
        } else if Some(step) == g.next() {
            "NEXT"
        } else {
            "WAIT"
        };
        let _ = writeln!(s, "[{status}] {}: {}", step.key(), step.title());
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        discovery::compose::{self, Project},
        engine::planner::Options,
    };
    fn plan() -> Plan {
        let project = Project {
            name: "fixture".into(),
            root: "/srv/fixture".into(),
            files: vec!["compose.yaml".into()],
            status: "running".into(),
        };
        let model=compose::parse(&project,&serde_json::json!({"services":{"web":{"image":"web:1","ports":[{"published":"8080","target":80}]}}})).unwrap();
        Plan {
            project,
            model,
            source: "old".into(),
            target: "new".into(),
            destination: "/srv/new".into(),
            options: Options::default(),
            containers: Default::default(),
            sqlite: vec![],
            proxies: vec![],
            size_kib: 0,
            estimate: Default::default(),
            free_kib: 0,
            target_engine: "b".into(),
            source_engine: "a".into(),
            notes: vec![],
            blockers: vec![],
            remaps: vec![],
            web: None,
        }
    }
    #[test]
    fn exact_routing_addresses_and_upstreams() {
        let p = plan();
        for bad in [
            "https://a.test,192.0.2.1,8080",
            "*.a.test,192.0.2.1,8080",
            "a.test,0.0.0.0,8080",
            "a.test,192.0.2.1,0",
            "a.test,192.0.2.1,8080,a.test",
            "a.test,192.0.2.1,8080,a.test;ls",
        ] {
            assert!(Site::parse(bad).is_err(), "{bad}");
        }
        let one = Site::parse("a.test,192.0.2.1,8080").unwrap();
        assert!(Guide::new(&p, false, vec![]).is_err());
        assert!(Guide::new(&p, true, vec![one.clone()]).is_err());
        assert!(Guide::new(&p, false, vec![one.clone(), one.clone()]).is_err());
        assert!(Guide::new(
            &p,
            false,
            vec![Site::parse("a.test,192.0.2.1,8081").unwrap()]
        )
        .is_err());
        let dual = Site::parse("a.test,2001:db8::1,8080").unwrap();
        let g = Guide::new(&p, false, vec![one, dual.clone()]).unwrap();
        assert!(dual.instruction(true).contains("a.test:443:[2001:db8::1]"));
        assert!(!g.instructions(Step::PublicTls).contains("--resolve"));
        assert!(g
            .instructions(Step::Dns)
            .contains("a.test AAAA 2001:db8::1"));
    }
    #[test]
    fn proof_requires_every_endpoint_and_cert_success() {
        let p = plan();
        let g = Guide::new(
            &p,
            false,
            vec![
                Site::parse("a.test,192.0.2.1,8080").unwrap(),
                Site::parse("a.test,2001:db8::1,8080").unwrap(),
            ],
        )
        .unwrap();
        let good = [
            "a.test 192.0.2.1 0 200".into(),
            "a.test 2001:db8::1 0 302".into(),
        ];
        assert!(g.tls_evidence(&good).is_ok());
        assert!(g.tls_evidence(&good[..1]).is_err());
        for wrong in [
            "a.test 192.0.2.2 0 200",
            "b.test 192.0.2.1 0 200",
            "a.test 192.0.2.1 60 200",
            "a.test 192.0.2.1 0 000",
            "a.test 192.0.2.1 0 500",
            "a.test 2001:db8::1 0 200",
        ] {
            assert!(g.tls_evidence(&[wrong.into(), good[1].clone()]).is_err());
        }
    }
    #[test]
    fn no_web_no_public_claim_and_all_data_required() {
        let mut p = plan();
        let g = Guide::new(&p, true, vec![]).unwrap();
        assert_eq!(
            g.steps(),
            vec![
                Step::Backup,
                Step::Dependencies,
                Step::Fence,
                Step::Application,
                Step::Final
            ]
        );
        p.options.restart_source = true;
        assert!(Guide::new(&p, true, vec![]).is_err());
        p.options.restart_source = false;
        p.options.volumes = false;
        assert!(Guide::new(&p, true, vec![]).is_err());
    }
}
