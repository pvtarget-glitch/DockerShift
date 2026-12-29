//! Narrow Express Nginx/TLS adapter. DNS always remains a separate operator
//! action. Only a selected, trusted single-domain certificate crosses SSH.
use super::{planner::Plan, recovery};
use crate::ssh::session::{script, Session};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

const ADAPTER: &str = include_str!("nginx_site.py");
const CERT_BUNDLE: &str = "web-certificate.tgz";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SourceSite {
    pub domain: String,
    pub source_port: u16,
    pub headers: Vec<String>,
    pub http11: bool,
    pub redirect: String,
    pub fingerprint: String,
    pub status: u16,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WebPlan {
    #[serde(flatten)]
    pub site: SourceSite,
    pub target_port: u16,
    pub target_ip: Ipv4Addr,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OriginReceipt {
    pub status: u16,
    pub config: String,
    pub certificate_dir: String,
    pub webroot: String,
    pub config_sha256: String,
}
#[derive(Deserialize)]
struct Discovery {
    site: Option<SourceSite>,
    blocker: Option<String>,
}
#[derive(Deserialize)]
struct Target {
    target_ip: Ipv4Addr,
}

pub async fn discover(src: &Session, dst: &Session, p: &mut Plan) -> Result<()> {
    if !p.options.express || p.model.ports.is_empty() || !p.blockers.is_empty() {
        return Ok(());
    }
    let raw = src
        .run(
            "discover selected Nginx site (read-only)",
            r#"exec python3 -I -c "$1" source "$2""#,
            &[ADAPTER, &serde_json::to_string(&p.model.ports)?],
        )
        .await?;
    let discovered: Discovery =
        serde_json::from_str(&raw).context("invalid redacted Nginx discovery")?;
    if let Some(reason) = discovered.blocker {
        p.blockers
            .push(format!("Web routing: {reason}. Choose Advanced."));
        return Ok(());
    }
    let Some(site) = discovered.site else {
        p.notes.push("No supported Nginx site identified. Proxy, DNS and TLS are not changed; absence of a match is not proof of no web traffic. Use Advanced for other routing.".into());
        return Ok(());
    };
    let matchers: Vec<_> = p
        .model
        .bindings
        .iter()
        .filter(|b| b.published == site.source_port)
        .collect();
    if matchers.len() != 1
        || matchers[0].host_ip.as_deref() != Some("127.0.0.1")
        || matchers[0].protocol() != "tcp"
        || !matchers[0].simple
    {
        p.blockers.push(
            "Web site upstream is not a single literal IPv4 loopback TCP binding; choose Advanced"
                .into(),
        );
        return Ok(());
    }
    let binding = matchers[0];
    let target_port = p
        .remaps
        .iter()
        .find(|m| &m.binding == binding)
        .map_or(binding.published, |m| m.new_port);
    // Target script returns only a validated target IPv4 address. A rejection
    // must not be interpreted as an available slot.
    let target = dst
        .run(
            "check conventional target Nginx and domain conflicts (read-only)",
            r#"exec python3 -I -c "$1" target "$2""#,
            &[ADAPTER, &serde_json::to_string(&site)?],
        )
        .await;
    let target = match target {
        Ok(v) => serde_json::from_str::<Target>(&v).context("invalid Nginx target receipt")?,
        Err(_) => {
            p.blockers.push("Target Nginx is unavailable, has incompatible shared 80/443 routing or domain/config conflicts. Choose Advanced; no site was changed.".into());
            return Ok(());
        }
    };
    let web = WebPlan {
        site,
        target_port,
        target_ip: target.target_ip,
    };
    validate(&web)?;
    p.notes.push(format!("Nginx: {} -> 127.0.0.1:{} on target {}; selected certificate only, HTTPS verified before DNS. DNS remains manual.",web.site.domain,web.target_port,web.target_ip));
    p.web = Some(web);
    Ok(())
}
pub fn validate(web: &WebPlan) -> Result<()> {
    use crate::discovery::proxy::domains;
    let d = &web.site.domain;
    if d.starts_with("*.")
        || domains(d) != [d.clone()]
        || web.site.source_port == 0
        || web.target_port == 0
        || web.target_ip.is_loopback()
        || web.target_ip.is_unspecified()
        || web.site.fingerprint.len() != 64
        || !web.site.fingerprint.bytes().all(|c| c.is_ascii_hexdigit())
        || !(200..400).contains(&web.site.status)
        || !matches!(web.site.redirect.as_str(), "301" | "308")
        || web.site.headers.iter().any(|h| {
            !matches!(
                h.as_str(),
                "Host" | "X-Real-IP" | "X-Forwarded-For" | "X-Forwarded-Proto"
            )
        })
    {
        bail!("invalid saved narrow site plan; use Advanced");
    }
    Ok(())
}
pub fn validate_for_plan(p: &Plan) -> Result<()> {
    if let Some(web) = &p.web {
        validate(web)?;
        if !p.options.express {
            bail!("managed site requires Express")
        }
        let b: Vec<_> = p
            .model
            .bindings
            .iter()
            .filter(|b| b.published == web.site.source_port)
            .collect();
        if b.len() != 1
            || !b[0].simple
            || b[0].host_ip.as_deref() != Some("127.0.0.1")
            || b[0].protocol() != "tcp"
        {
            bail!("saved site does not match a dedicated loopback binding")
        }
        let target = p
            .remaps
            .iter()
            .find(|m| &m.binding == b[0])
            .map_or(b[0].published, |m| m.new_port);
        if target != web.target_port {
            bail!("saved site does not match the confirmed effective port")
        }
    }
    Ok(())
}
fn bundle_path(stage: &str) -> String {
    format!("{stage}/{CERT_BUNDLE}")
}

pub async fn prepare(
    src: &Session,
    dst: &Session,
    web: &WebPlan,
    source_stage: &str,
    target_stage: &str,
) -> Result<()> {
    validate(web)?;
    let site = serde_json::to_string(web)?;
    let receipt = recovery::snapshot(
        src,
        source_stage,
        CERT_BUNDLE,
        &script(r#"exec python3 -I -c "$1" export "$2""#, &[ADAPTER, &site]),
    )
    .await
    .context("could not safely stage selected domain certificate before downtime")?;
    recovery::transfer(
        src,
        dst,
        source_stage,
        target_stage,
        &receipt,
        None,
        &|_| {},
    )
    .await?;
    verify_staged(dst, web, target_stage).await
}
pub async fn verify_staged(dst: &Session, web: &WebPlan, target_stage: &str) -> Result<()> {
    validate(web)?;
    let raw = dst
        .run(
            "recheck target site conflicts and IPv4 endpoint",
            r#"exec python3 -I -c "$1" target "$2""#,
            &[ADAPTER, &serde_json::to_string(web)?],
        )
        .await?;
    let actual: Target = serde_json::from_str(&raw)?;
    if actual.target_ip != web.target_ip {
        bail!("target site address changed since preview")
    }
    dst.run(
        "validate private staged certificate on target (no install)",
        r#"exec python3 -I -c "$1" bundle "$2" "$3""#,
        &[
            ADAPTER,
            &serde_json::to_string(web)?,
            &bundle_path(target_stage),
        ],
    )
    .await?;
    Ok(())
}
pub async fn install(
    dst: &Session,
    web: &WebPlan,
    target_stage: &str,
    op: &str,
) -> Result<OriginReceipt> {
    validate(web)?;
    let raw=dst.run("install only operation-owned Nginx site; nginx -t, reload and origin HTTPS",
        r#"exec python3 -I -c "$1" install "$2" "$3" "$4""#,
        &[ADAPTER,&serde_json::to_string(web)?,op,&bundle_path(target_stage)]).await
        .context("site installation/verification failed; scoped rollback attempted on the target, inspect only this operation's files; source must remain stopped")?;
    let reply: serde_json::Value = serde_json::from_str(&raw)?;
    if reply.get("installation_failed").and_then(|v| v.as_bool()) == Some(true) {
        match reply.get("rollback").and_then(|v|v.as_str()) {
            Some("complete")=>bail!("site installation failed; scoped rollback completed, unrelated infrastructure unchanged"),
            Some("not_started")=>bail!("site installation preconditions failed; no site was installed"),
            _=>bail!("site installation failed; scoped rollback incomplete; inspect only this operation's infrastructure"),
        }
    }
    let receipt: OriginReceipt = serde_json::from_value(reply)?;
    if receipt.status != web.site.status
        || receipt.config != format!("/etc/nginx/conf.d/dockshift-{op}.conf")
        || receipt.certificate_dir != format!("/etc/nginx/dockshift-{op}")
        || receipt.webroot != format!("/var/lib/dockshift-web-{op}")
        || receipt.config_sha256.len() != 64
        || !receipt.config_sha256.bytes().all(|c| c.is_ascii_hexdigit())
    {
        bail!("invalid origin HTTPS receipt")
    }
    Ok(receipt)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RenewalReceipt {
    pub status: u16,
    pub lineage: String,
    pub fingerprint: String,
    pub config_sha256: String,
    pub renewal_tested: bool,
}
fn public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0)
        || (a == 198 && (b == 18 || b == 19)))
}
async fn verify_public(web: &WebPlan) -> Result<()> {
    validate(web)?;
    if !public_ipv4(web.target_ip) {
        bail!("post-DNS automation needs a direct public IPv4 target; use Advanced for NAT, IPv6 or CDN fronting");
    }
    let addrs = tokio::time::timeout(
        std::time::Duration::from_secs(12),
        tokio::net::lookup_host((web.site.domain.as_str(), 443)),
    )
    .await
    .context("DNS lookup timeout")??;
    let unique: std::collections::BTreeSet<_> = addrs.map(|a| a.ip()).collect();
    if unique != std::collections::BTreeSet::from([std::net::IpAddr::V4(web.target_ip)]) {
        bail!("DNS does not resolve exclusively to the confirmed new IPv4 address. Change DNS manually, wait for propagation, retry. No ACME request was sent.");
    }
    let mut cmd = tokio::process::Command::new("curl");
    cmd.kill_on_drop(true)
        .args([
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--max-time",
            "15",
            "--proto",
            "=https",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code} %{ssl_verify_result} %{remote_ip}",
            &format!("https://{}/", web.site.domain),
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped());
    let out = tokio::time::timeout(std::time::Duration::from_secs(20), cmd.output())
        .await
        .context("public HTTPS timeout")??;
    let expected = format!("{} 0 {}", web.site.status, web.target_ip);
    if !out.status.success() || String::from_utf8_lossy(&out.stdout).trim() != expected {
        bail!(
            "public HTTPS did not verify at the expected address/status; no ACME request was sent"
        )
    }
    let mut http = tokio::process::Command::new("curl");
    http.kill_on_drop(true)
        .args([
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--max-time",
            "15",
            "--proto",
            "=http",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code} %{remote_ip}",
            &format!(
                "http://{}/.well-known/acme-challenge/dockshift-nonexistent-readiness-probe",
                web.site.domain
            ),
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped());
    let out = tokio::time::timeout(std::time::Duration::from_secs(20), http.output())
        .await
        .context("public HTTP-01 readiness timeout")??;
    if !out.status.success()
        || String::from_utf8_lossy(&out.stdout).trim() != format!("404 {}", web.target_ip)
    {
        bail!("public HTTP-01 path did not reach the managed target webroot; no ACME request was sent")
    }
    Ok(())
}
/// DNS is changed by the operator. --yes permits exactly one dedicated ACME
/// lineage, never a global renewal, registration, or existing site's edits.
/// No repair/reissue is attempted after an ambiguous interrupted issuance.
pub async fn finish(
    dst: &Session,
    store: &super::journal::Store,
    j: &mut super::journal::Journal,
    yes: bool,
) -> Result<serde_json::Value> {
    if j.phase != super::journal::Phase::Committed || j.express_backup.is_none() {
        bail!("web-finish requires a committed Express migration")
    }
    let web = j
        .plan
        .web
        .as_ref()
        .context("no automatically installed site in this operation")?;
    let origin = j
        .summary
        .as_ref()
        .and_then(|s| s.origin.as_ref())
        .context("no verified origin receipt")?;
    if dst
        .run(
            "identify target engine before web finish",
            "docker info -f '{{.ID}}'",
            &[],
        )
        .await?
        .trim()
        != j.plan.target_engine
    {
        bail!("target SSH alias now identifies a different Docker engine")
    }
    verify_public(web).await?;
    if let Some(already) = &j.renewal {
        return Ok(
            serde_json::json!({"public_https_verified":true,"renewal_record":already,"note":"A dedicated issuance is already recorded; no ACME mutation repeated."}),
        );
    }
    let web_json = serde_json::to_string(web)?;
    let receipt_json = serde_json::to_string(origin)?;
    let checked=dst.run("check installed site, existing Certbot timer and unused lineage (read-only)",
        r#"exec python3 -I -c "$1" renew-check "$2" "$3" "$4""#,&[ADAPTER,&web_json,&j.id,&receipt_json]).await
        .context("scoped renewal unavailable (existing Certbot account/timer, direct DNS and unused managed site required); use Advanced")?;
    let checked: serde_json::Value = serde_json::from_str(&checked)?;
    if !yes {
        return Ok(
            serde_json::json!({"public_https_verified":true,"plan":checked,"note":"Read-only. --yes authorizes a dedicated certificate and scoped ACME renewal test, no other sites."}),
        );
    }
    j.events.push(format!(
        "{} begin dedicated ACME operation; never repeat an ambiguous issuance",
        jiff::Timestamp::now()
    ));
    store.save(j)?;
    let raw=dst.run("issue dedicated webroot certificate and test scoped renewal",
        r#"exec python3 -I -c "$1" renew "$2" "$3" "$4""#,&[ADAPTER,&web_json,&j.id,&receipt_json]).await
        .context("scoped renewal not completed; inspect the operation-owned lineage and temporary certificate. No global renewal or automatic retry.")?;
    let receipt: RenewalReceipt = serde_json::from_str(&raw)?;
    if receipt.status != web.site.status
        || receipt.lineage != format!("dockshift-{}", j.id)
        || !receipt.renewal_tested
        || [&receipt.fingerprint, &receipt.config_sha256]
            .iter()
            .any(|v| v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        bail!("invalid certificate renewal receipt")
    }
    j.renewal = Some(receipt.clone());
    j.events.push(format!(
        "{} dedicated certificate installed and scoped ACME dry-run passed",
        jiff::Timestamp::now()
    ));
    store.save(j)?;
    verify_public(web).await?;
    Ok(
        serde_json::json!({"public_https_verified":true,"renewal":receipt,"note":"Dedicated webroot lineage, scoped renewal dry-run, existing timer and deploy hook verified. Business acceptance still requires your checks."}),
    )
}
