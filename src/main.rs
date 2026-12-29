use anyhow::{bail, Context, Result};
use clap::Parser;
use dockshift::{
    cli::{Action, Cli},
    config::ssh_config,
    discovery::compose,
    engine::{
        executor::{execute, Event},
        planner::{build, Options},
    },
    ssh::session::Session,
    tui::app,
};
use std::{
    io,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
};
use tokio_util::sync::CancellationToken;
fn logging() -> Result<()> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or(
            PathBuf::from(std::env::var_os("HOME").context("HOME is unset")?).join(".local/share"),
        );
    let dir = base.join("dockshift/logs");
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(dir.join(
            format!("{}.log", jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::UTC).date()),
        ))?;
    tracing_subscriber::fmt()
        .with_writer(std::sync::Mutex::new(file))
        .with_ansi(false)
        .with_target(false)
        .init();
    Ok(())
}
#[tokio::main]
async fn main() -> Result<()> {
    let args = Cli::parse();
    logging()?;
    let token = CancellationToken::new();
    let c = token.clone();
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let waiter = tokio::spawn(async move {
        tokio::select! {_=tokio::signal::ctrl_c()=>{},_=sigterm.recv()=>{}}
        c.cancel();
    });
    let result = run(args, token).await;
    waiter.abort();
    result
}
async fn run(cli: Cli, cancel: CancellationToken) -> Result<()> {
    match cli.command {
        None => app::start(cancel).await?,
        Some(Action::Wizard { action }) => run_wizard(action, cancel).await?,
        Some(Action::WebFinish { id, yes }) => {
            let (store, mut j) = dockshift::engine::journal::Store::load(&id)?;
            let t = Session::new(&j.plan.target, cancel)?;
            let result = dockshift::engine::web::finish(&t, &store, &mut j, yes).await;
            t.close().await;
            println!("{}", serde_json::to_string_pretty(&result?)?);
        }
        Some(Action::Profiles { action }) => {
            use dockshift::{
                cli::ProfileAction,
                config::profiles::{Profile, Profiles},
            };
            let mut profiles = Profiles::open()?;
            match action {
                ProfileAction::List => {
                    println!("{}", serde_json::to_string_pretty(&profiles.entries)?)
                }
                ProfileAction::Add {
                    name,
                    host,
                    label,
                    root,
                    replace,
                } => {
                    profiles.add(&name, Profile { host, label, root }, replace)?;
                    println!("Profile {name} saved");
                }
                ProfileAction::Remove { name } => {
                    profiles.remove(&name)?;
                    println!("Profile {name} removed");
                }
            }
        }
        Some(Action::Report { id, format, output }) => {
            let (_, j) = dockshift::engine::journal::Store::load(&id)?;
            let report = dockshift::engine::report::render(&j, format)?;
            if let Some(path) = output {
                use std::io::Write;
                let mut file = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(path)?;
                file.write_all(report.as_bytes())?;
                file.sync_all()?;
            } else {
                print!("{report}")
            }
        }
        Some(Action::Jobs) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&dockshift::engine::journal::Store::list()?)?
            );
        }
        Some(Action::Recover { id, rollback, yes }) => {
            let (store, mut j) = dockshift::engine::journal::Store::load(&id)?;
            if !yes {
                println!("{}", serde_json::to_string_pretty(&j)?);
                return Ok(());
            }
            let a = Session::new(&j.plan.source, cancel.clone())?;
            let b = Session::new(&j.plan.target, cancel)?;
            let result = dockshift::engine::executor::recover(
                &a,
                &b,
                &store,
                &mut j,
                rollback,
                &|e| match e {
                    Event::Phase(s) => eprintln!("[dockshift] {s}"),
                    Event::Note(s) => eprintln!("{s}"),
                    Event::Bytes(_, _) => {}
                },
            )
            .await;
            tokio::join!(a.close(), b.close());
            let result = result?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({"phase":j.phase,"summary":result})
                )?
            );
        }
        Some(Action::Hosts) => {
            for h in ssh_config::configured()? {
                println!("{h}");
            }
        }
        Some(Action::Inspect { host }) => {
            let s = Session::new(&dockshift::config::profiles::resolve(&host)?.host, cancel)?;
            let r = async {
                let projects = compose::list(&s).await?;
                let mut items = vec![];
                for p in projects {
                    match compose::model(&s, &p).await {
                        Ok(m) => items.push(serde_json::json!({"project":p,"topology":m})),
                        Err(e) if e.is::<dockshift::discovery::scope::UnsafeRoot>() => {
                            items.push(serde_json::json!({"project":p,"blocker":e.to_string()}));
                        }
                        Err(e) => return Err(e),
                    }
                }
                serde_json::to_writer_pretty(io::stdout(), &items)?;
                println!();
                Ok::<_, anyhow::Error>(())
            }
            .await;
            s.close().await;
            r?;
        }
        Some(Action::Migrate {
            from,
            to,
            project,
            mode,
            destination,
            transfer,
            restart_source,
            proxy,
            express,
            bandwidth_mib,
            dry_run: _,
            yes,
        }) => {
            let from = dockshift::config::profiles::resolve(&from)?;
            let to = dockshift::config::profiles::resolve(&to)?;
            let s = Session::new(&from.host, cancel.clone())?;
            let t = Session::new(&to.host, cancel)?;
            let r = async {
                let p = compose::list(&s)
                    .await?
                    .into_iter()
                    .find(|p| p.name == project)
                    .context("selected Compose project not found")?;
                let mut plan = build(
                    &s,
                    &t,
                    p,
                    destination.unwrap_or_else(|| format!("{}/{project}", to.root)),
                    Options {
                        mode,
                        transfer,
                        express,
                        proxy,
                        restart_source,
                        bandwidth_mib,
                        ..Default::default()
                    },
                )
                .await?;
                if express && plan.blockers.is_empty() {
                    if let Err(e) = dockshift::engine::express::eligible(&plan) {
                        plan.blockers.push(e.to_string());
                    } else if let Err(e) = dockshift::engine::express::db_scope(&s, &plan).await {
                        plan.blockers.push(format!("{e:#}"));
                    }
                }
                if !yes {
                    serde_json::to_writer_pretty(io::stdout(), &plan)?;
                    println!();
                    if !plan.blockers.is_empty() {
                        bail!("migration blocked; resolve preflight findings");
                    }
                    return Ok(());
                }
                let notify = |e| match e {
                    Event::Phase(s) => eprintln!("[dockshift] {s}"),
                    Event::Note(s) => eprintln!("{s}"),
                    Event::Bytes(_, _) => {}
                };
                let result = if express {
                    let (store, mut j) = dockshift::engine::express::prepare(&plan)?;
                    dockshift::engine::express::apply(&s, &t, &store, &mut j, &notify).await?
                } else {
                    execute(&s, &t, &plan, &notify).await?
                };
                serde_json::to_writer_pretty(io::stdout(), &result)?;
                println!();
                Ok(())
            }
            .await;
            tokio::join!(s.close(), t.close());
            r?;
        }
    }
    Ok(())
}

async fn run_wizard(action: dockshift::cli::WizardAction, cancel: CancellationToken) -> Result<()> {
    use dockshift::{
        cli::WizardAction as W,
        config::profiles,
        engine::{cutover, journal::Store},
    };
    match action {
        W::Prepare {
            from,
            to,
            project,
            destination,
            mode,
            transfer,
            no_web,
            site,
            review_proxy,
        } => {
            let sites = site
                .iter()
                .map(|x| cutover::Site::parse(x))
                .collect::<Result<Vec<_>>>()?;
            if no_web != sites.is_empty() {
                bail!("choose --no-web or one or more --site values")
            }
            let from = profiles::resolve(&from)?;
            let to = profiles::resolve(&to)?;
            let a = Session::new(&from.host, cancel.clone())?;
            let b = Session::new(&to.host, cancel)?;
            let r = async {
                let p = compose::list(&a)
                    .await?
                    .into_iter()
                    .find(|p| p.name == project)
                    .context("selected Compose project not found")?;
                let plan = build(
                    &a,
                    &b,
                    p,
                    destination.unwrap_or_else(|| format!("{}/{project}", to.root)),
                    Options {
                        mode,
                        transfer,
                        proxy: review_proxy,
                        ..Options::default()
                    },
                )
                .await?;
                if !plan.blockers.is_empty() {
                    bail!("preflight blockers: {}", plan.blockers.join("; "))
                }
                let id = cutover::prepare(&plan, no_web, sites)?;
                let (_, j) = Store::load(&id)?;
                print!("{}", cutover::describe(&j)?);
                Ok::<_, anyhow::Error>(())
            }
            .await;
            tokio::join!(a.close(), b.close());
            r?;
        }
        W::List => {
            let rows = Store::list()?
                .into_iter()
                .filter(|v| v["guided"] == true)
                .collect::<Vec<_>>();
            println!("{}", serde_json::to_string_pretty(&rows)?);
        }
        W::Status { id } => {
            let (_, j) = Store::load(&id)?;
            print!("{}", cutover::describe(&j)?);
        }
        W::Confirm {
            id,
            step,
            receipt,
            yes,
        } => {
            if !yes {
                bail!("read wizard status; --yes explicitly attests the observed manual checks")
            }
            let (store, mut j) = Store::load(&id)?;
            cutover::confirm(&store, &mut j, step, &receipt)?;
            print!("{}", cutover::describe(&j)?);
        }
        W::Apply { id, yes } => {
            if !yes {
                bail!("--yes required to apply the confirmed plan")
            }
            let (store, mut j) = Store::load(&id)?;
            let a = Session::new(&j.plan.source, cancel.clone())?;
            let b = Session::new(&j.plan.target, cancel)?;
            let r = cutover::apply(&a, &b, &store, &mut j, &|e| match e {
                Event::Phase(s) => eprintln!("[dockshift] {s}"),
                Event::Note(s) => eprintln!("{s}"),
                Event::Bytes(_, _) => {}
            })
            .await;
            tokio::join!(a.close(), b.close());
            r?;
            print!("{}", cutover::describe(&j)?);
        }
        W::Export { id, format, output } => {
            let (_, j) = Store::load(&id)?;
            let visual = cutover::describe(&j)?;
            let g = j.guide.as_ref().context("not a guided operation")?;
            let text=match format {
                dockshift::engine::report::Format::Markdown=>format!("# DockShift private cutover checklist\n\n```text\n{visual}\n```\n\n## Operator evidence (UTC)\n\n{}",serde_json::to_string_pretty(&g.confirmations)?),
                dockshift::engine::report::Format::Json=>serde_json::to_string_pretty(&serde_json::json!({"journal":j,"checklist":visual}))?+"\n"
            };
            if let Some(path) = output {
                use std::io::Write;
                let mut file = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(path)?;
                file.write_all(text.as_bytes())?;
                file.sync_all()?;
            } else {
                print!("{text}")
            }
        }
    }
    Ok(())
}
