use crate::engine::journal::Journal;
use anyhow::Result;
use std::fmt::Write as _;
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Format {
    Json,
    Markdown,
}
fn safe(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .flat_map(|c| match c {
            '<' => "&lt;".chars().collect::<Vec<_>>(),
            '>' => "&gt;".chars().collect(),
            '&' => "&amp;".chars().collect(),
            '|' => "&#124;".chars().collect(),
            '\x60' => "&#96;".chars().collect(),
            _ => vec![c],
        })
        .collect()
}
pub fn render(j: &Journal, f: Format) -> Result<String> {
    if matches!(f, Format::Json) {
        return Ok(serde_json::to_string_pretty(j)? + "\n");
    }
    let mut out = String::new();
    writeln!(out,"# DockShift migration report\n\nOperation: {}\n\nPhase: {:?}\n\nProject: {}\n\nFrom: {} to {}\n\nDestination: {}\n\nMode: {:?} / {:?}\n\nEstimated volume: {} KiB\n",safe(&j.id),j.phase,safe(&j.plan.project.name),safe(&j.plan.source),safe(&j.plan.target),safe(&j.plan.destination),j.plan.options.mode,j.plan.options.transfer,j.plan.size_kib)?;
    writeln!(
        out,
        "## Verified transferred snapshots\n\n| Artifact | Bytes | SHA-256 |\n|---|---:|---|"
    )?;
    for a in &j.transferred {
        writeln!(
            out,
            "| {} | {} | {} |",
            safe(&a.artifact),
            a.bytes,
            safe(&a.sha256)
        )?
    }
    if let Some(web) = &j.plan.web {
        writeln!(
            out,
            "\nSelected managed site: {} → {}:443 → 127.0.0.1:{} (DNS manual).",
            safe(&web.site.domain),
            web.target_ip,
            web.target_port
        )?;
    }
    if let Some(s) = &j.summary {
        writeln!(
            out,
            "\nTarget verification recorded. Published ports: {:?}. Source running: {}.\n\n{}",
            s.ports,
            s.source_running,
            safe(&s.note)
        )?;
    } else {
        writeln!(
            out,
            "\nNo verified successful migration summary has been recorded."
        )?;
    }
    if let Some(r) = &j.renewal {
        writeln!(
            out,
            "\nDedicated certificate lineage: {}. Scoped ACME dry-run: {}.",
            safe(&r.lineage),
            r.renewal_tested
        )?;
    }
    writeln!(out, "\n## Operation history\n")?;
    for e in &j.events {
        writeln!(out, "- {}", safe(e))?
    }
    writeln!(out,"\nPrivate operator report. Verify application-level data and fence the other host before DNS changes.")?;
    Ok(out)
}
