//! Scripts execute on the selected host, returning only bounded status codes.
use crate::ssh::session::{script, Session};
use anyhow::Result;

const HOST: &str = include_str!("redis_host.py");
const CONTAINER: &str = include_str!("redis_container.sh");
const RUN: &str = r#"exec python3 -I -c "$1" "$2" "$3" "$4""#;

pub fn dump(cid: &str) -> String {
    script(RUN, &[HOST, cid, "dump", CONTAINER])
}

pub async fn blocker(s: &Session, cid: &str) -> Result<Option<&'static str>> {
    let code = s
        .run(
            "read-only Redis preflight",
            RUN,
            &[HOST, cid, "check", CONTAINER],
        )
        .await?;
    Ok(match code.trim() {
        "ready" => None,
        "auth" => Some("Redis authentication failed or ambiguous: verify the configured default user's REDIS_PASSWORD / VALKEY_PASSWORD, *_FILE, or a single direct --requirepass argument. Do not print or paste secrets."),
        "layout" => Some("unsupported Redis settings: require standalone primary, no replicas or named ACL users/ACL file, appendonly=no, dir=/data and dbfilename=dump.rdb"),
        _ => Some("cannot verify Redis: require Docker access, redis-cli/valkey-cli, CONFIG GET, INFO and ACL DRYRUN default BGSAVE (Redis 7+/Valkey)"),
    })
}

pub async fn target(s: &Session, cid: &str) -> Result<()> {
    s.run(
        "verify restored Redis is accepting authenticated commands and uses the expected RDB",
        RUN,
        &[HOST, cid, "target", CONTAINER],
    )
    .await?;
    Ok(())
}
