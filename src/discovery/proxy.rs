use crate::ssh::session::{absolute, Session};
use anyhow::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyFile {
    pub path: String,
    pub domains: Vec<String>,
    pub sha256: String,
}

/// Accept only ordinary domain names from the matched site's own header.
/// Do not expose credentials, arbitrary directives or other vhosts.
pub fn domains(names: &str) -> Vec<String> {
    static VALID: OnceLock<Regex> = OnceLock::new();
    let valid=VALID.get_or_init(||Regex::new(r"(?i)^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$").expect("literal regex"));
    let mut result = Vec::new();
    for word in names.split(|c: char| c.is_whitespace() || c == ',') {
        let w = word.trim_end_matches(';');
        let w = w
            .strip_prefix("https://")
            .or_else(|| w.strip_prefix("http://"))
            .unwrap_or(w);
        let w = w
            .rsplit_once(':')
            .filter(|(_, p)| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
            .map(|(h, _)| h)
            .unwrap_or(w);
        if w.len() <= 253 && valid.is_match(w) {
            result.push(w.to_ascii_lowercase());
        }
    }
    result.sort();
    result.dedup();
    result
}
pub async fn candidates(s: &Session, ports: &[u16]) -> Result<Vec<ProxyFile>> {
    if ports.is_empty() {
        return Ok(vec![]);
    }
    let ports = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join("|");
    // Match a local upstream and an unambiguous single-site file. Shared or
    // complex configs remain manual, rather than copying unrelated sites.
    let script = r#"for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf /etc/caddy/Caddyfile /etc/caddy/conf.d/*;do
        test -f "$f" && test -r "$f" || continue
        physical=$(readlink -f -- "$f") || continue
        case "$physical" in /etc/nginx/*|/etc/caddy/*) ;; *) continue;; esac
        test "$(stat -c %s -- "$physical")" -le 1048576 || continue
        grep -Eq "^[[:space:]]*(proxy_pass|reverse_proxy)[[:space:]]+(https?://)?(localhost|127\.0\.0\.1|\[::1\]):($1)([/;[:space:]]|$)" "$physical" || continue
        case "$f" in
          /etc/nginx/*)
            names=$(awk '/^[[:space:]]*server[[:space:]]*\{/ {n++} /^[[:space:]]*server_name[[:space:]]/ {lines++;sub(/^[[:space:]]*server_name[[:space:]]+/,""); sub(/;.*/,"");v=$0} END {if(n!=1||lines!=1)exit 1;print v}' "$physical") || continue;;
          *)
            names=$(awk '/^[^[:space:]#}].*\{[[:space:]]*$/ {n++;sub(/[[:space:]]*\{.*/,"");v=$0} END{if(n!=1)exit 1;print v}' "$physical") || continue;;
        esac
        sum=$(sha256sum -- "$physical"); printf '%s\t%s\t%s\n' "$physical" "${sum%% *}" "$names"
    done"#;
    let out = s
        .run(
            "identify single-site proxy configurations",
            script,
            &[&ports],
        )
        .await?;
    let mut files = Vec::new();
    for line in out.lines() {
        let mut f = line.splitn(3, '\t');
        if let (Some(p), Some(sum), Some(names)) = (f.next(), f.next(), f.next()) {
            let domains = domains(names);
            if absolute(p).is_ok()
                && !domains.is_empty()
                && sum.len() == 64
                && sum.bytes().all(|c| c.is_ascii_hexdigit())
                && !files.iter().any(|x: &ProxyFile| x.path == p)
            {
                files.push(ProxyFile {
                    path: p.into(),
                    sha256: sum.into(),
                    domains,
                });
            }
        }
    }
    Ok(files)
}
