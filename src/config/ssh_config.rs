//! Only enumerate literal aliases. OpenSSH itself resolves configuration,
//! including Match, Port, IdentityFile, ProxyJump and first-match precedence.
use anyhow::{bail, Context, Result};
use std::{
    collections::{BTreeSet, HashSet},
    fs,
    path::{Path, PathBuf},
};

pub fn host(value: &str) -> Result<&str> {
    let bad = value.is_empty()
        || value.len() > 253
        || value.starts_with('-')
        || value.split('@').count() > 2
        || value.split('@').any(|s| s.is_empty() || s.starts_with('-'))
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.:@[]".contains(&c));
    if bad {
        bail!("invalid SSH destination; use a literal Host alias or user@hostname");
    }
    Ok(value)
}
pub fn aliases(path: &Path) -> Result<Vec<String>> {
    fn visit(
        path: &Path,
        root: &Path,
        set: &mut BTreeSet<String>,
        seen: &mut HashSet<PathBuf>,
        depth: usize,
    ) -> Result<()> {
        if depth > 16 || seen.len() >= 256 {
            bail!("SSH Include limit exceeded");
        }
        if !path.exists() {
            return Ok(());
        }
        if !seen.insert(fs::canonicalize(path)?) {
            return Ok(());
        }
        if fs::metadata(path)?.len() > 1024 * 1024 {
            bail!("SSH config too large");
        }
        let content = fs::read_to_string(path).context("read SSH config")?;
        for line in content.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let line = line.replacen('=', " ", 1);
            let mut fields = line.split_whitespace();
            match fields.next().unwrap_or("").to_ascii_lowercase().as_str() {
                "host" => {
                    for v in fields {
                        let v = v.trim_matches('"');
                        if host(v).is_ok() {
                            set.insert(v.into());
                        }
                    }
                }
                "include" => {
                    for pattern in fields {
                        let p = pattern.trim_matches('"');
                        let p = if let Some(rest) = p.strip_prefix("~/") {
                            root.parent().unwrap_or(root).join(rest)
                        } else {
                            root.join(p)
                        };
                        for entry in glob::glob(p.to_str().context("non-UTF8 include")?)? {
                            visit(&entry?, root, set, seen, depth + 1)?;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
    let mut set = BTreeSet::new();
    visit(
        path,
        path.parent().unwrap_or(Path::new(".")),
        &mut set,
        &mut HashSet::new(),
        0,
    )?;
    Ok(set.into_iter().collect())
}
pub fn configured() -> Result<Vec<String>> {
    aliases(&PathBuf::from(std::env::var_os("HOME").context("HOME is unset")?).join(".ssh/config"))
}
