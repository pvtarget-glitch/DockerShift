use crate::{
    cli::{Mode, Transfer},
    config::profiles,
    discovery::compose::{self, Project},
    engine::{
        cutover::{self, Site},
        executor::Event,
        express,
        journal::Store,
        planner::{build, Options, Plan},
    },
    ssh::session::Session,
};
use anyhow::{bail, Context, Result};
use crossterm::{
    event::{self, Event as Input, KeyCode, KeyEventKind},
    execute as term_exec,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::{
    io::{self, IsTerminal},
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Screen {
    Hosts,
    Projects,
    Express,
    Plan,
    WizardSetup,
    Wizard,
    Resume,
    Progress,
    Summary,
}
impl Screen {
    pub fn name(self) -> &'static str {
        match self {
            Self::Hosts => "1 Hosts",
            Self::Projects => "2 Projects",
            Self::Express => "3 Express",
            Self::Plan => "3 Dry-run",
            Self::WizardSetup => "4 Routing",
            Self::Wizard => "5 Cutover",
            Self::Resume => "Saved cutovers",
            Self::Progress => "6 Progress",
            Self::Summary => "7 Report",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WizardPrompt {
    Sites,
    Receipts,
}
pub struct Ui {
    pub screen: Screen,
    pub hosts: [String; 2],
    pub aliases: Vec<String>,
    pub side: usize,
    pub host_cursor: [usize; 2],
    pub host_draft: String,
    pub index: usize,
    pub scroll: u16,
    pub profile_name: Option<String>,
    profile_candidate: Option<profiles::Profile>,
    delete_profile: Option<String>,
    pub projects: Vec<Project>,
    pub metadata: Vec<String>,
    pub destination: String,
    pub opt: Options,
    pub plan: Option<Plan>,
    pub msg: String,
    pub edit: bool,
    pub lines: Vec<String>,
    pub phase: usize,
    pub speed: f64,
    pub label: String,
    pub wizard_id: Option<String>,
    pub wizard_text: String,
    pub wizard_input: String,
    pub wizard_prompt: Option<WizardPrompt>,
    pub saved_wizards: Vec<(String, String)>,
}
impl Ui {
    pub fn side_name(side: usize) -> &'static str {
        if side == 0 {
            "Source"
        } else {
            "Target"
        }
    }

    fn highlight(&self) -> Option<&str> {
        self.aliases
            .get(self.host_cursor[self.side])
            .map(String::as_str)
    }

    fn refresh_hosts(&mut self) -> Result<()> {
        let next = profiles::choices()?;
        for cursor in &mut self.host_cursor {
            let previous = self.aliases.get(*cursor);
            *cursor = previous
                .and_then(|name| next.iter().position(|v| v == name))
                .unwrap_or_else(|| (*cursor).min(next.len().saturating_sub(1)));
        }
        self.aliases = next;
        Ok(())
    }

    fn confirm_host(&mut self, value: String) {
        if let Some(index) = self.aliases.iter().position(|h| h == &value) {
            self.host_cursor[self.side] = index;
        }
        self.hosts[self.side] = value;
        self.msg = if self.hosts[1 - self.side].is_empty() {
            format!(
                "{} selected. Tab: choose {}.",
                Self::side_name(self.side),
                Self::side_name(1 - self.side)
            )
        } else {
            "Both selected. Enter: inspect (read-only).".into()
        };
    }

    fn open_wizard(&mut self, id: String) -> Result<()> {
        let (_, j) = Store::load(&id)?;
        self.wizard_text = cutover::describe(&j)?;
        self.wizard_id = Some(id);
        self.wizard_prompt = None;
        self.wizard_input.clear();
        self.screen = Screen::Wizard;
        self.scroll = 0;
        Ok(())
    }

    fn prepare_wizard(&mut self, no_web: bool, sites: Vec<Site>) -> Result<()> {
        let plan = self.plan.as_ref().context("run dry-run first")?;
        let id = cutover::prepare(plan, no_web, sites)?;
        self.open_wizard(id)?;
        self.msg = "Saved checklist; confirm only observed checks.".into();
        Ok(())
    }

    fn record_wizard(&mut self, receipts: Vec<String>) -> Result<()> {
        let id = self.wizard_id.clone().context("missing checklist")?;
        let (store, mut j) = Store::load(&id)?;
        let step = j
            .guide
            .as_ref()
            .and_then(|g| g.next())
            .context("checklist already complete")?;
        cutover::confirm(&store, &mut j, step, &receipts)?;
        drop(store);
        self.open_wizard(id)?;
        self.msg = "Checkpoint attested and saved locally.".into();
        Ok(())
    }

    fn inspect_pair(&self) -> Result<[profiles::Profile; 2]> {
        for (i, host) in self.hosts.iter().enumerate() {
            if host.is_empty() {
                bail!(
                    "Choose {} with Space first (Tab switches sides).",
                    Self::side_name(i)
                );
            }
        }
        let source = profiles::resolve(&self.hosts[0])?;
        let target = profiles::resolve(&self.hosts[1])?;
        if source.host == target.host {
            bail!("Source and Target must be different. Choose another host.");
        }
        Ok([source, target])
    }
}
struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = term_exec!(io::stdout(), LeaveAlternateScreen);
    }
}
pub async fn project_metadata(s: &Session, p: &Project) -> Result<String> {
    let m = compose::model(s, p).await?;
    let size = s
        .run("estimate compose files", r#"du -sk -- "$1""#, &[&p.root])
        .await?;
    Ok(format!(
        "{} KiB · {}",
        size.split_whitespace().next().unwrap_or("?"),
        m.services
            .iter()
            .filter_map(|s| s.db.map(|db| format!("{}:{db:?}", s.name)))
            .collect::<Vec<_>>()
            .join(", ")
    ))
}
pub async fn start(cancel: CancellationToken) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("interactive terminal required; use dockshift --help for CLI")
    }
    let aliases = profiles::choices()?;
    let mut u = Ui {
        screen: Screen::Hosts,
        hosts: [String::new(), String::new()],
        aliases,
        side: 0,
        host_cursor: [0; 2],
        host_draft: String::new(),
        index: 0,
        scroll: 0,
        profile_name: None,
        profile_candidate: None,
        delete_profile: None,
        projects: vec![],
        metadata: vec![],
        destination: String::new(),
        opt: Options::default(),
        plan: None,
        msg: String::new(),
        edit: false,
        lines: vec![],
        phase: 0,
        speed: 0.,
        label: String::new(),
        wizard_id: None,
        wizard_text: String::new(),
        wizard_input: String::new(),
        wizard_prompt: None,
        saved_wizards: vec![],
    };
    enable_raw_mode()?;
    let _restore = Restore;
    term_exec!(io::stdout(), EnterAlternateScreen)?;
    let mut term = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    let mut sessions: Option<(Session, Session)> = None;
    let mut selected = 0;
    let mut original = String::new();
    let result:Result<()>=async{loop{
        if cancel.is_cancelled(){break}
        term.draw(|f|super::ui::draw(f,&u))?;
        if !event::poll(Duration::from_millis(100))?{continue}let Input::Key(k)=event::read()? else{continue};if k.kind==KeyEventKind::Release{continue}
        if k.modifiers.contains(event::KeyModifiers::CONTROL)&&k.code==KeyCode::Char('c'){break}
        if let Some(prompt)=u.wizard_prompt {
            match k.code {
                KeyCode::Esc=>{u.wizard_prompt=None;u.wizard_input.clear();u.msg="Input cancelled".into();},
                KeyCode::Backspace=>{u.wizard_input.pop();},
                KeyCode::Char(c)if !c.is_control() && u.wizard_input.len()<4096=>u.wizard_input.push(c),
                KeyCode::Enter=>{
                    let input=u.wizard_input.clone();
                    let action=match prompt {
                        WizardPrompt::Sites=>input.split_whitespace().map(Site::parse).collect::<Result<Vec<_>>>().and_then(|sites|u.prepare_wizard(false,sites)),
                        WizardPrompt::Receipts=>u.record_wizard(input.split(';').map(str::trim).filter(|x|!x.is_empty()).map(str::to_owned).collect()),
                    };
                    if let Err(e)=action {u.msg=e.to_string();}
                }
                _=>{}
            }
            continue
        }
        if let Some(name)=u.delete_profile.take(){
            if k.code==KeyCode::Char('D'){
                match profiles::Profiles::open().and_then(|mut p|p.remove(&name)){
                    Ok(())=>{u.refresh_hosts()?;for value in &mut u.hosts{if value==&format!("profile:{name}"){value.clear()}}u.msg=format!("Profile {name} removed locally");},
                    Err(e)=>u.msg=e.to_string()
                }
            }else{u.msg="Profile deletion cancelled".into();}
            continue
        }
        if let Some(name)=u.profile_name.as_mut(){
            match k.code{
                KeyCode::Enter=>{
                    let key=u.profile_name.take().unwrap_or_default();
                    if let Some(profile)=u.profile_candidate.take(){
                        match profiles::Profiles::open().and_then(|mut p|p.add(&key,profile,false)){
                            Ok(())=>{u.refresh_hosts()?;u.msg=format!("Profile {key} saved locally");},
                            Err(e)=>u.msg=e.to_string()
                        }
                    }
                }
                KeyCode::Esc=>{u.profile_name=None;u.profile_candidate=None;u.msg="Profile creation cancelled".into();},
                KeyCode::Backspace=>{name.pop();},
                KeyCode::Char(c)if !c.is_control() && name.len()<48=>name.push(c),
                _=>{}
            }
            continue
        }
        if u.edit && u.screen==Screen::Hosts{
            match k.code{
                KeyCode::Enter=>match profiles::resolve(&u.host_draft){
                    Ok(_)=>{let value=std::mem::take(&mut u.host_draft);u.confirm_host(value);u.edit=false;},
                    Err(e)=>u.msg=e.to_string(),
                },
                KeyCode::Esc=>{u.host_draft.clear();u.edit=false;u.msg="Edit cancelled".into();},
                KeyCode::Backspace=>{u.host_draft.pop();},
                KeyCode::Char(c)if !c.is_control() && u.host_draft.len()<253=>u.host_draft.push(c),
                _=>{}
            }
            continue
        }
        if u.edit{
            let value=&mut u.destination;
            match k.code{KeyCode::Enter=>u.edit=false,KeyCode::Esc=>{*value=original.clone();u.edit=false;},KeyCode::Char(c)if !c.is_control()&&value.len()<1024=>value.push(c),KeyCode::Backspace=>{value.pop();},_=>{}}continue
        }
        let max=match u.screen{Screen::Projects=>u.projects.len(),Screen::Resume=>u.saved_wizards.len(),Screen::Plan=>7,_=>0}.saturating_sub(1);
        match k.code{
            KeyCode::Char('q')=>break,
            KeyCode::Char('r') if u.screen==Screen::Hosts=>{ match Store::list(){Ok(rows)=>{u.saved_wizards=rows.into_iter().filter(|v|v["guided"]==true).filter_map(|v|Some((v["id"].as_str()?.to_owned(),format!("{} | {}",v["project"].as_str()?,v["phase"].as_str()?)))).collect();u.saved_wizards.sort();u.screen=Screen::Resume;u.index=0;u.msg="Choose saved cutover; Enter opens without SSH".into();},Err(e)=>u.msg=e.to_string()} },
            KeyCode::Enter if u.screen==Screen::Resume=>{if let Some((id,_))=u.saved_wizards.get(u.index).cloned(){match u.open_wizard(id){Ok(_)=>u.msg="Saved checklist restored".into(),Err(e)=>u.msg=e.to_string()}}},
            KeyCode::PageUp if matches!(u.screen,Screen::Express|Screen::Plan|Screen::Summary|Screen::Wizard)=>u.scroll=u.scroll.saturating_sub(8),
            KeyCode::PageDown if matches!(u.screen,Screen::Express|Screen::Plan|Screen::Summary)=>u.scroll=u.scroll.saturating_add(8),
            KeyCode::Char('+') if u.screen==Screen::Plan=>{u.opt.bandwidth_mib=(u.opt.bandwidth_mib+5).min(10000);u.plan=None;u.scroll=0;},
            KeyCode::Char('-') if u.screen==Screen::Plan=>{u.opt.bandwidth_mib=u.opt.bandwidth_mib.saturating_sub(5).max(1);u.plan=None;u.scroll=0;},
            KeyCode::Up if u.screen==Screen::Hosts=>{let c=&mut u.host_cursor[u.side];*c=c.saturating_sub(1);},
            KeyCode::Down if u.screen==Screen::Hosts=>{let c=&mut u.host_cursor[u.side];*c=c.saturating_add(1).min(u.aliases.len().saturating_sub(1));},
            KeyCode::Up=>u.index=u.index.saturating_sub(1),KeyCode::Down=>u.index=(u.index+1).min(max),
            KeyCode::Tab if u.screen==Screen::Hosts=>u.side=1-u.side,
            KeyCode::Char('p') if u.screen==Screen::Hosts=>{
                let selected=u.highlight().unwrap_or(&u.hosts[u.side]);
                let value=if u.hosts[u.side].is_empty(){selected}else{&u.hosts[u.side]};
                match profiles::resolve(value){Ok(profile)=>{u.profile_candidate=Some(profile);u.profile_name=Some(String::new());},Err(e)=>u.msg=e.to_string()}
            }
            KeyCode::Char('D') if u.screen==Screen::Hosts=>{
                if let Some(key)=u.highlight().and_then(|name|name.strip_prefix("profile:")).map(str::to_owned){
                    u.delete_profile=Some(key.clone());u.msg=format!("Press D again to remove local profile {key}; any other key cancels.");
                }else{u.msg="Select a saved profile first".into()}
            }
            KeyCode::Char('e') if matches!(u.screen,Screen::Hosts|Screen::Plan)=>{u.plan=None;u.edit=true;if u.screen==Screen::Hosts{u.host_draft=u.hosts[u.side].clone();u.msg.clear();}else{original=u.destination.clone();}},
            KeyCode::Char(' ') if u.screen==Screen::Hosts=>{if let Some(h)=u.highlight().map(str::to_owned){u.confirm_host(h);}else{u.msg="No aliases. Press e to enter a host.".into();}},
            KeyCode::Char(' ') if u.screen==Screen::Plan=>{u.plan=None;u.scroll=0;match u.index{0=>u.opt.copy_files= !u.opt.copy_files,1=>u.opt.databases= !u.opt.databases,2=>u.opt.volumes= !u.opt.volumes,3=>u.opt.proxy= !u.opt.proxy,4=>u.opt.restart_source= !u.opt.restart_source,5=>u.opt.mode=if u.opt.mode==Mode::Cold{Mode::Hot}else{Mode::Cold},6=>u.opt.transfer=if u.opt.transfer==Transfer::Direct{Transfer::Relay}else{Transfer::Direct},_=>{}}},
            KeyCode::Esc=>{u.index=0;u.plan=None;u.screen=match u.screen{Screen::Projects=>Screen::Hosts,Screen::Express|Screen::Plan=>Screen::Projects,Screen::WizardSetup=>Screen::Plan,Screen::Wizard|Screen::Resume=>Screen::Hosts,_=>break};},
            KeyCode::Enter if u.screen==Screen::Hosts=>{
                let pair=u.inspect_pair().and_then(|[a,b]|{let a=Session::new(&a.host,cancel.child_token())?;let b=Session::new(&b.host,a.cancel.clone())?;Ok((a,b))});
                let (a,b)=match pair{Ok(pair)=>pair,Err(e)=>{u.msg=e.to_string();continue}};
                if let Some((old_a,old_b))=sessions.take(){tokio::join!(old_a.close(),old_b.close());}
                let res=compose::list(&a).await;match res{Ok(projects)=>{u.metadata.clear();for p in &projects{u.metadata.push(project_metadata(&a,p).await.unwrap_or_else(|e|if e.is::<crate::discovery::scope::UnsafeRoot>(){"BLOCK: choose a dedicated project directory".into()}else{"metadata unavailable".into()}));}u.projects=projects;u.index=0;u.screen=Screen::Projects;u.msg="Select the project to migrate".into();},Err(e)=>u.msg=e.to_string()};sessions=Some((a,b));
            }
            KeyCode::Enter if u.screen==Screen::Projects=>{if let Some(p)=u.projects.get(u.index){selected=u.index;u.destination=format!("{}/{}",profiles::resolve(&u.hosts[1])?.root,p.name);u.scroll=0;u.index=0;u.opt=Options{express:true,..Options::default()};u.plan=None;u.screen=Screen::Express;u.msg="Checking selected project (read-only)...".into();term.draw(|f|super::ui::draw(f,&u))?;let (a,b)=sessions.as_ref().context("missing SSH sessions")?;match build(a,b,u.projects[selected].clone(),u.destination.clone(),u.opt.clone()).await{Ok(mut plan)=>{if express::eligible(&plan).is_ok(){if let Err(e)=express::db_scope(a,&plan).await{plan.blockers.push(format!("{e:#}"));}}u.msg=match express::eligible(&plan){Ok(())=>"Ready for Express. Review before M.".into(),Err(e)=>format!("BLOCK: {e}")};u.plan=Some(plan);},Err(e)=>u.msg=format!("BLOCK: {e:#}")}}},
            KeyCode::Char('a') if u.screen==Screen::Express=>{u.opt.express=false;u.screen=Screen::Plan;u.plan=None;u.index=0;u.scroll=0;u.msg="Advanced: Enter to run read-only preflight".into();}
            KeyCode::Enter if u.screen==Screen::Plan=>{let (a,b)=sessions.as_ref().context("missing SSH sessions")?;match build(a,b,u.projects[selected].clone(),u.destination.clone(),u.opt.clone()).await{Ok(p)=>{u.plan=Some(p);u.msg="Review plan. Uppercase M opens guided cutover (no transfer yet).".into();},Err(e)=>{u.plan=None;u.msg=e.to_string();}}},
            KeyCode::Char('M') if u.screen==Screen::Plan=>{
                let Some(plan)=u.plan.as_ref()else{u.msg="Run preflight first".into();continue};if !plan.blockers.is_empty(){u.msg="Resolve blocked preflight checks first".into();continue}
                if !plan.options.copy_files || !plan.options.databases || !plan.options.volumes || plan.options.restart_source {u.msg="Wizard requires all data; source must stay stopped.".into();continue}
                u.screen=Screen::WizardSetup;u.msg="Choose explicitly: n no-web / w domain(s)".into();u.scroll=0;
            }
            KeyCode::Char('n') if u.screen==Screen::WizardSetup=>{if let Err(e)=u.prepare_wizard(true,vec![]){u.msg=e.to_string()}},
            KeyCode::Char('w') if u.screen==Screen::WizardSetup=>{u.wizard_prompt=Some(WizardPrompt::Sites);u.wizard_input.clear();u.msg="Enter HOST,IP,PORT[,CNAME]; separate sites by spaces".into();},
            KeyCode::Char('C') if u.screen==Screen::Wizard=>{
                let action=(||->Result<()>{
                    let (lock,j)=Store::load(u.wizard_id.as_deref().context("missing checklist")?)?;
                    let g=j.guide.as_ref().context("not guided")?;
                    let step=g.next().context("already complete")?;
                    if g.ready() || (g.apply_started && j.phase!=crate::engine::journal::Phase::Committed){bail!("data migration must finish first")}
                    drop(lock);
                    if step.tls(){u.wizard_prompt=Some(WizardPrompt::Receipts);u.wizard_input.clear();u.msg="Paste successful curl receipt line(s) separated by ;".into();}
                    else{u.record_wizard(vec![])?;}
                    Ok(())
                })();
                if let Err(e)=action{u.msg=e.to_string()}
            }
            KeyCode::Char('M') if matches!(u.screen,Screen::Express|Screen::Wizard)=>{
                let quick=u.screen==Screen::Express;
                let (store,mut j)=if quick{
                    let Some(p)=u.plan.as_ref() else {u.msg="No valid plan. Return to project selection.".into();continue};
                    match express::prepare(p){Ok(v)=>v,Err(e)=>{u.msg=format!("BLOCK: {e:#}");continue}}
                }else{
                let id=u.wizard_id.clone().context("missing wizard")?;
                let ready=(||->Result<bool>{let (_,j)=Store::load(&id)?;Ok(j.guide.as_ref().is_some_and(|g|g.ready())&&j.phase==crate::engine::journal::Phase::Preparing)})();
                match ready{Ok(true)=>{},Ok(false)=>{u.msg="Complete preparation checkpoints; or inspect existing migration".into();continue},Err(e)=>{u.msg=e.to_string();continue}}
                Store::load(&id)?};
                let id=j.id.clone();let retained=j.express_backup.clone();
                if let Some((a,b))=sessions.take(){tokio::join!(a.close(),b.close());}
                let a=Session::new(&j.plan.source,cancel.child_token())?;let b=Session::new(&j.plan.target,a.cancel.clone())?;let signal=a.cancel.clone();
                u.lines.clear();u.phase=0;u.speed=0.;u.label.clear();
                let (tx,mut rx)=mpsc::channel::<Event>(64);let (important,mut stages)=mpsc::unbounded_channel::<Event>();
                let mut task=tokio::spawn(async move{let emit=|e|match e {Event::Bytes(_,_)=>{let _=tx.try_send(e);},_=>{let _=important.send(e);}};let result=if quick{Box::pin(express::apply(&a,&b,&store,&mut j,&emit)).await}else{Box::pin(cutover::apply(&a,&b,&store,&mut j,&emit)).await};tokio::join!(a.close(),b.close());result});
                u.screen=Screen::Progress;let mut started=Instant::now();
                let mut succeeded=false;
                loop{
                    while let Ok(e)=stages.try_recv(){match e{Event::Phase(p)=>{u.lines.push(p.into());u.phase+=1;},Event::Note(p)=>u.lines.push(p),_=>{}}}
                    while let Ok(Event::Bytes(n,bytes))=rx.try_recv(){if u.label!=n{u.label=n;started=Instant::now();}u.speed=bytes as f64/1048576./started.elapsed().as_secs_f64().max(0.1);}
                    // A broken terminal must cancel and await rollback, not detach a worker.
                    if term.draw(|f|super::ui::draw(f,&u)).is_err(){signal.cancel();}
                    if event::poll(Duration::from_millis(0)).unwrap_or(false) {if let Ok(Input::Key(k))=event::read(){if matches!(k.code,KeyCode::Esc|KeyCode::Char('q')|KeyCode::Char('c')){signal.cancel();}}}
                    tokio::select!{r=&mut task=>{match r?{Ok(s)=>{succeeded=true;if quick{u.lines=vec![format!("Project transferred to {}:{}",s.target,s.path),s.note]}else{u.lines.push(serde_json::to_string_pretty(&s)?)}},Err(e)=>{u.lines.push(format!("{e:#}"));if let Some(path)=&retained{u.lines.push(format!("Local backup directory retained: {path}. Only a manifest + RESTORE-CHECK means the restore rehearsal passed."));}}};break},_=tokio::time::sleep(Duration::from_millis(80))=>{}}
                }
                u.screen=Screen::Summary;u.scroll=0;u.msg=format!("Migration report | {id}");
                if succeeded && !quick {match u.open_wizard(id){Ok(())=>u.msg="Migration report: data verified; application checks pending".into(),Err(e)=>u.msg=e.to_string()}}
            }
            KeyCode::Enter if u.screen==Screen::Summary=>break,_=>{}
        }
    }Ok(())}.await;
    if let Some((a, b)) = sessions {
        tokio::join!(a.close(), b.close());
    }
    result
}
