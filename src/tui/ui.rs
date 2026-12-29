use super::app::{Screen, Ui, WizardPrompt};
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Gauge, Paragraph, Wrap},
    Frame,
};
pub fn draw(f: &mut Frame, u: &Ui) {
    let rows = regions(
        f.area(),
        if u.screen == Screen::Hosts && u.msg.contains('\n') {
            8
        } else {
            2
        },
    );
    let title = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    f.render_widget(
        Paragraph::new(format!(
            " DockShift {}   /   {} ",
            env!("CARGO_PKG_VERSION"),
            u.screen.name()
        ))
        .style(title)
        .block(Block::default().borders(Borders::ALL)),
        rows[0],
    );
    if u.screen == Screen::Hosts {
        let area = rows[1];
        // At phone widths use the whole row per host. On very short screens
        // use columns instead so each side keeps at least one visible choice.
        let panels = if area.width < 66 && area.height >= 10 {
            let h = area.height / 2;
            [
                Rect::new(area.x, area.y, area.width, h),
                Rect::new(area.x, area.y + h, area.width, area.height - h),
            ]
        } else {
            columns(area)
        };
        for (i, r) in panels.iter().enumerate() {
            let active = u.side == i;
            let name = Ui::side_name(i);
            let block = Block::default()
                .borders(Borders::ALL)
                .title(if active {
                    format!("{name} [active]")
                } else {
                    name.into()
                })
                .border_style(if active { title } else { Style::default() });
            let value = &u.hosts[i];
            let mut text = if active && u.edit {
                format!("Edit: {}\n", u.host_draft)
            } else if value.is_empty() {
                "Selected: (none)\n".into()
            } else {
                format!("Selected: {value}\n")
            };
            let visible = usize::from(r.height.saturating_sub(3));
            let cursor = u.host_cursor[i];
            let start = (cursor + 1).saturating_sub(visible);
            for (j, h) in u.aliases.iter().enumerate().skip(start).take(visible) {
                let arrow = if active && !u.edit && j == cursor {
                    "›"
                } else {
                    " "
                };
                let mark = if h == value { "✓" } else { " " };
                text += &format!("{arrow} {mark} {h}\n");
            }
            f.render_widget(Paragraph::new(text).block(block), *r);
        }
    } else {
        let mut body = match u.screen {
            Screen::Projects => {
                let mut b =
                    String::from("Project · Status · Size · Database services · Directory\n\n");
                for (i, p) in u
                    .projects
                    .iter()
                    .enumerate()
                    .skip(u.index.saturating_sub(10))
                    .take(22)
                {
                    b += &format!(
                        "{} {} · {} · {} · {}\n",
                        if i == u.index { "›" } else { " " },
                        p.name,
                        p.status,
                        u.metadata.get(i).map(String::as_str).unwrap_or("unknown"),
                        p.root
                    );
                }
                b
            }
            Screen::Express => {
                let mut body = format!("{} → {}\n{}\n", u.hosts[0], u.hosts[1], u.destination);
                if let Some(p) = &u.plan {
                    body += &format!("Project: {} ({})\n", p.project.name, p.project.root);
                    let dbs = p
                        .model
                        .services
                        .iter()
                        .filter_map(|s| s.db.map(|db| format!("{} ({db:?})", s.name)))
                        .collect::<Vec<_>>()
                        .join(", ");
                    body+=&format!("Copy project + .env, {} named volume(s); DB: {}\nData estimate: {} MiB; target free: {} MiB. Downtime unknown.\n",p.model.volumes.len(),if dbs.is_empty(){"none"}else{&dbs},p.size_kib.div_ceil(1024),p.free_kib/1024);
                    if let Ok(dir) = crate::engine::express::root() {
                        body += &format!("Retained local backup (.env included, not encrypted): {}/<operation>\n", dir.display());
                    }
                    body+="\nM permits downtime and migration. Source will remain stopped.\nConfirm only if external writers, jobs, bot events and deploys are paused.\nDockShift tests backup restoration before starting target services.\n";
                    body += &format!(
                        "Effective published ports: {:?}. Firewall and DNS stay unchanged.\n",
                        crate::engine::ports::effective(&p.model, &p.remaps)
                    );
                    for m in &p.remaps {
                        body += &format!(
                            "REMAP {} {}:{} -> {} (container {}/{})\n",
                            m.binding.service,
                            m.binding.host_ip.as_deref().unwrap_or(""),
                            m.binding.published,
                            m.new_port,
                            m.binding.target,
                            m.binding.protocol()
                        );
                    }
                    if !p.remaps.is_empty() {
                        body += "M confirms there are no direct consumers of the old port. Keep the generated ports override on later deploys.\n";
                    }
                    if let Some(web) = &p.web {
                        body += &format!("WEB {} -> {}:443 -> 127.0.0.1:{}\nOwn Nginx site + selected certificate only; verify trusted origin HTTPS. DNS manually after data checks.\n",web.site.domain,web.target_ip,web.target_port);
                    } else {
                        body += "No automatic site selected; proxy and TLS unchanged. No match is not proof of no web traffic.\n";
                    }
                    if u.msg.starts_with("BLOCK:") {
                        body += &format!("\n{}\nChoose Advanced for a manual cutover plan.", u.msg);
                    }
                }
                body
            }
            Screen::Plan => {
                let mut b = format!(
                    "{} → {}\nDestination: {}\nBandwidth estimate: {} MiB/s (+/-)\n\n",
                    u.hosts[0], u.hosts[1], u.destination, u.opt.bandwidth_mib
                );
                let items = [
                    format!(
                        "[{}] Project files and .env (required)",
                        tick(u.opt.copy_files)
                    ),
                    format!("[{}] Logical DB snapshots", tick(u.opt.databases)),
                    format!("[{}] Application volumes", tick(u.opt.volumes)),
                    format!(
                        "[{}] Discover proxy metadata (no config copies)",
                        tick(u.opt.proxy)
                    ),
                    format!("[{}] Leave source stopped", tick(!u.opt.restart_source)),
                    format!("Consistency: {:?}", u.opt.mode),
                    format!("Transport: {:?}", u.opt.transfer),
                ];
                for (i, line) in items.iter().enumerate() {
                    b += &format!("{} {line}\n", if i == u.index { "›" } else { " " });
                }
                if let Some(p) = &u.plan {
                    b += &format!(
                        "\nEstimate: {} MiB / free: {} MiB. DB-data binds excluded: {}.\n",
                        p.size_kib / 1024,
                        p.free_kib / 1024,
                        p.model.db_binds.len()
                    );
                    b += &format!(
                        "Preflight: {} blocker(s), {} note(s)\n",
                        p.blockers.len(),
                        p.notes.len()
                    );
                    let e = &p.estimate;
                    b+=&format!("Files: {} KiB · DB: {} KiB · volumes: {} KiB\nSource free: {} MiB · target free: {} MiB\nAt {} MiB/s: ~{}s transfer only (uncompressed model; not downtime)\n\n",e.project_files_kib,e.database_storage_kib,e.app_volume_kib,e.source_free_kib/1024,e.target_free_kib/1024,p.options.bandwidth_mib,e.transfer_seconds);
                    for service in &p.model.services {
                        b += &format!(
                            "SERVICE {} · {} · {:?}\n",
                            service.name, service.image, service.db
                        );
                    }
                    for volume in &p.model.volumes {
                        b += &format!(
                            "VOLUME {} · {:?} · {}\n",
                            volume.name, volume.kind, volume.service
                        );
                    }
                    for x in &p.model.db_binds {
                        b += &format!("EXCLUDED raw DB bind: {x}\n");
                    }
                    for x in &p.proxies {
                        b += &format!("PROXY review: {} ({})\n", x.path, x.domains.join(", "));
                    }
                    b += &format!("Published ports: {:?}\n", p.model.ports);
                    for msg in &p.blockers {
                        b += &format!("BLOCK: {msg}\n");
                    }
                    for msg in &p.notes {
                        b += &format!("• {msg}\n");
                    }
                }
                b
            }
            Screen::WizardSetup => {
                let mut body=String::from("Step 1: Choose infrastructure routing\n\nn = NO-WEB (bot/internal workload; no domain cutover)\nw = WEB (enter every intended domain, target IP and published upstream port)\n\nNo proxies, DNS, certs or secrets changed automatically.\n");
                if let Some(p) = &u.plan {
                    body += &format!("Published ports: {:?}\n", p.model.ports);
                    for p in &p.proxies {
                        body += &format!("Matched: {} — {}\n", p.path, p.domains.join(", "));
                    }
                    body +=
                        "No match does NOT prove no web traffic; inspect actual dependencies.\n";
                }
                body
            }
            Screen::Wizard => u.wizard_text.clone(),
            Screen::Resume => {
                let mut b = String::from("Saved cutovers (local only)\n");
                let visible = usize::from(rows[1].height.saturating_sub(3));
                for (i, (id, name)) in u
                    .saved_wizards
                    .iter()
                    .enumerate()
                    .skip((u.index + 1).saturating_sub(visible))
                    .take(visible)
                {
                    b += &format!("{} {id} {name}\n", if i == u.index { "›" } else { " " });
                }
                if u.saved_wizards.is_empty() {
                    b += "No saved cutovers";
                }
                b
            }
            Screen::Progress | Screen::Summary => u.lines.join("\n"),
            _ => String::new(),
        };
        if let Some(prompt) = u.wizard_prompt {
            let help = match prompt {
                WizardPrompt::Sites => "WEB: HOST,IP,PORT[,CNAME]; sites separated by spaces",
                WizardPrompt::Receipts => {
                    "TLS receipts: HOST IP 0 HTTP-STATUS; separate rows by semicolon"
                }
            };
            body = format!(
                "{help}\n> {}\nEnter save · Esc cancel\n\n{body}",
                u.wizard_input
            );
        }
        let height = rows[1].height.saturating_sub(2);
        let width = rows[1].width.saturating_sub(2).max(1) as usize;
        let rendered = body
            .lines()
            .map(|line| line.chars().count().max(1).div_ceil(width))
            .sum::<usize>()
            .min(u16::MAX as usize) as u16;
        let max_scroll = rendered.saturating_sub(height);
        let scroll = if matches!(
            u.screen,
            Screen::Express | Screen::Plan | Screen::Summary | Screen::Wizard
        ) {
            if u.wizard_prompt.is_some() {
                0
            } else {
                u.scroll.min(max_scroll)
            }
        } else if u.screen == Screen::Progress {
            max_scroll
        } else {
            0
        };
        f.render_widget(
            Paragraph::new(body)
                .wrap(Wrap { trim: false })
                .scroll((scroll, 0))
                .block(Block::default().borders(Borders::ALL)),
            rows[1],
        );
    }
    if u.screen == Screen::Progress {
        f.render_widget(
            Gauge::default()
                .gauge_style(Style::default().fg(Color::Cyan))
                .ratio(
                    (u.phase as f64
                        / if u.opt.mode == crate::cli::Mode::Hot {
                            11.0
                        } else {
                            10.0
                        })
                    .min(1.0),
                )
                .label(format!("{} · {:.1} MiB/s", u.label, u.speed)),
            rows[2],
        );
    } else {
        f.render_widget(
            Paragraph::new(
                u.profile_name
                    .as_ref()
                    .map(|n| format!("New profile name: {n} · Enter save · Esc cancel"))
                    .unwrap_or_else(|| u.msg.clone()),
            )
            .wrap(Wrap { trim: true })
            .style(Style::default().fg(Color::Yellow)),
            rows[2],
        );
    }
    let hint = if u.wizard_prompt.is_some() {
        "Type safe values only · Enter save · Esc discard"
    } else if u.edit {
        "Type a value · Enter save · Esc discard"
    } else {
        match u.screen{Screen::Hosts=>"↑↓ move · Space choose · Tab side · Enter inspect · e edit · p save · D remove · r resume · q quit",Screen::Projects=>"↑↓ project · Enter Express plan · Esc hosts · q quit",Screen::Express=>"M migrate + stop source · a Advanced · PgUp/PgDn details · Esc back",Screen::Plan=>"↑↓ component · Space toggle · e target path · Enter dry-run · M wizard · PgUp/PgDn details · +/- bandwidth · Esc back",Screen::WizardSetup=>"n no-web · w web · Esc back",Screen::Wizard=>"C attest observed checks · M migrate when ready · PgUp/PgDn details · Esc hosts",Screen::Resume=>"↑↓ select · Enter resume · Esc hosts",Screen::Progress=>"Live migration · q/Esc request cancel; after target starts retain data",Screen::Summary=>"PgUp/PgDn report · q or Enter close"}
    };
    f.render_widget(
        Paragraph::new(hint)
            .wrap(Wrap { trim: true })
            .block(Block::default().borders(Borders::TOP)),
        rows[3],
    );
}
fn tick(v: bool) -> char {
    if v {
        'x'
    } else {
        ' '
    }
}

// A four-row, two-column UI needs no constraint solver or layout cache.
// Keep the original Rust 1.82 support without invoking Ratatui's legacy LRU.
fn regions(area: Rect, status_height: u16) -> [Rect; 4] {
    let title = area.height.min(3);
    let status = area
        .height
        .saturating_sub(title)
        .min(status_height.min((area.height / 3).max(2)));
    let footer = area
        .height
        .saturating_sub(title + status)
        .min(if area.width < 66 { 4 } else { 3 });
    let body = area.height.saturating_sub(title + status + footer);
    let sizes = [title, body, status, footer];
    let mut y = area.y;
    sizes.map(|h| {
        let row = Rect::new(area.x, y, area.width, h);
        y = y.saturating_add(h);
        row
    })
}
fn columns(area: Rect) -> [Rect; 2] {
    let left = area.width / 2;
    [
        Rect::new(area.x, area.y, left, area.height),
        Rect::new(
            area.x.saturating_add(left),
            area.y,
            area.width - left,
            area.height,
        ),
    ]
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rectangular_layout_stays_inside_terminal() {
        for width in [1, 40, 80, 150] {
            for height in [1, 5, 12, 24, 50] {
                let area = Rect::new(0, 0, width, height);
                let row = regions(area, 2);
                assert_eq!(
                    row.iter().map(|r| r.height as u32).sum::<u32>(),
                    height as u32
                );
                assert!(row.iter().all(|r| r.y + r.height <= height));
                let col = columns(row[1]);
                assert_eq!(col[0].width + col[1].width, width);
            }
        }
    }
}
