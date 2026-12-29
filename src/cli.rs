use clap::{Parser, Subcommand, ValueEnum};
#[derive(Parser)]
#[command(version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Action>,
}
#[derive(Subcommand)]
pub enum Action {
    /// After manual DNS, verify public HTTPS and optionally issue a dedicated
    /// HTTP-01 certificate with existing Certbot and renewal scheduler.
    WebFinish {
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Prepare, resume, inspect and attest a guided infrastructure cutover.
    Wizard {
        #[command(subcommand)]
        action: WizardAction,
    },
    /// Manage local named server profiles (SSH credentials remain in OpenSSH).
    Profiles {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Export a migration report. Never contacts either server.
    Report {
        id: String,
        #[arg(long, value_enum, default_value = "markdown")]
        format: crate::engine::report::Format,
        /// New output file. Existing files are never overwritten.
        #[arg(long)]
        output: Option<std::path::PathBuf>,
    },
    /// List saved migration operations (private metadata, no SSH contact).
    Jobs,
    /// Inspect or resume one interrupted migration. --yes is required to mutate.
    Recover {
        /// Operation ID shown in jobs.
        id: String,
        /// Discard the incomplete destination and restore source. Never combine with resume.
        #[arg(long)]
        rollback: bool,
        #[arg(long)]
        yes: bool,
    },
    /// List literal SSH aliases without connecting.
    Hosts,
    /// Inspect project metadata (never emits the resolved environment).
    Inspect {
        #[arg(long)]
        host: String,
    },
    /// Print a plan; --yes is required to start a migration.
    Migrate {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        project: String,
        #[arg(long, value_enum, default_value = "cold")]
        mode: Mode,
        /// New absolute directory under an existing target parent. Never overwrite.
        #[arg(long)]
        destination: Option<String>,
        #[arg(long, value_enum, default_value = "relay")]
        transfer: Transfer,
        /// Repeat the original start on source after success (beware two writers).
        #[arg(long)]
        restart_source: bool,
        /// Discover only matched proxy metadata. No raw proxy config or certificate is copied.
        #[arg(long)]
        proxy: bool,
        /// Same guarded cold backup/migration path as the default TUI.
        #[arg(long, conflicts_with = "restart_source")]
        express: bool,
        /// Assumed sustained throughput in MiB/s (estimate only).
        #[arg(long,default_value_t=10,value_parser=clap::value_parser!(u32).range(1..=10000))]
        bandwidth_mib: u32,
        #[arg(long, conflicts_with = "yes")]
        dry_run: bool,
        #[arg(long)]
        yes: bool,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum, serde::Serialize, serde::Deserialize)]
pub enum Mode {
    Hot,
    Cold,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum, serde::Serialize, serde::Deserialize)]
pub enum Transfer {
    Relay,
    Direct,
}

#[derive(Subcommand)]
pub enum ProfileAction {
    List,
    Add {
        name: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long, default_value = "/srv")]
        root: String,
        #[arg(long)]
        replace: bool,
    },
    Remove {
        name: String,
    },
}

#[derive(Subcommand)]
pub enum WizardAction {
    /// Read-only dry-run and save a new checklist. Choose no-web or supply site(s).
    Prepare {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        destination: Option<String>,
        #[arg(long, value_enum, default_value = "cold")]
        mode: Mode,
        #[arg(long, value_enum, default_value = "relay")]
        transfer: Transfer,
        #[arg(long, conflicts_with = "site")]
        no_web: bool,
        /// HOST,IP,UPSTREAM-PORT[,CNAME]; repeat for every address/domain
        #[arg(long)]
        site: Vec<String>,
        /// Read metadata of matching single-site proxy configurations; do not copy configs.
        #[arg(long)]
        review_proxy: bool,
    },
    /// List saved guided cutovers.
    List,
    /// Read the checklist and current stage without contacting hosts.
    Status { id: String },
    /// Record a manual attestation for the next checkpoint. No external actions.
    Confirm {
        id: String,
        #[arg(value_enum)]
        step: crate::engine::cutover::Step,
        /// Required for TLS checkpoints; repeat for each planned endpoint.
        #[arg(long)]
        receipt: Vec<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Start transfer only after backup, dependency and writer-fencing confirmations.
    Apply {
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Export private checklist and observed receipts, without contacting hosts.
    Export {
        id: String,
        #[arg(long, value_enum, default_value = "markdown")]
        format: crate::engine::report::Format,
        #[arg(long)]
        output: Option<std::path::PathBuf>,
    },
}
