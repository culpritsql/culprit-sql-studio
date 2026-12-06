mod activity_cmd;
mod admission_cmd;
mod agents;
mod bounded_output;
mod collect_cmd;
mod collection_shutdown;
mod commands;
mod conn_cmd;
mod dashboard_cmd;
mod evidence_cmd;
mod fleet_cmd;
mod incident_cmd;
mod lint_cmd;
mod live_cmd;
mod locks;
mod logs_cmd;
mod notify_cmd;
mod outbox_cmd;
mod output;
mod plan_cmd;
mod query_assets_cmd;
mod resources_cmd;
mod scan_capture;
mod service_cmd;
mod share_cmd;
mod ssh;
mod sync_inventory_cmd;
#[cfg(test)]
mod test_support;
mod timeline_cmd;
mod update_cmd;
mod waits_cmd;
mod window_cmd;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use culprit_auth::SignInEvent;
use culprit_core::analysis::QueryOrder;
use culprit_core::{Error, Report, Severity, SnapshotOptions, t};
use culprit_workspace::Workspace;
use output::{Format, Out};

#[derive(Parser)]
#[command(
    name = "culprit",
    version,
    about = "Find what is slowing your database down.",
    long_about = "Find what is slowing your database down.\n\nCulprit reads statistics views only (safe on production), ranks what it finds by share of database time, and gives each finding a stable id, a fix and a way to verify it. Output is JSON when stdout is not a terminal.",
    after_help = "Examples:\n  culprit conn add shop-staging --url 'Server=tcp:shop-staging.database.windows.net;Database=shop;Authentication=Active Directory Default' --env staging\n  culprit scan shop-staging\n  culprit show shop-staging 'missing-index:dbo.Orders(CustomerId)'\n  culprit top shop-staging --by cpu -n 10 --format json\n  culprit explain shop-staging --sql 'SELECT * FROM dbo.Orders WHERE CustomerId = 1'\n  claude mcp add culprit -- culprit mcp     # serve Culprit to coding agents"
)]
struct Cli {
    /// Output format. Defaults to text in a terminal, JSON otherwise.
    #[arg(long, global = true, value_enum)]
    format: Option<Format>,
    /// Shorthand for --format json.
    #[arg(long, global = true)]
    json: bool,
    /// The language to write findings and notes in (`es`, `fr`, `de`; English by default). JSON output, read by
    /// scripts and coding agents, stays in English.
    #[arg(long, global = true, env = "CULPRIT_LANG", value_name = "CODE")]
    lang: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct ChangesArgs {
    connection: String,
    #[arg(long, value_parser = parse_workload_population, value_name = "ID", help = t!("cli.scan.workload_population"))]
    workload_population: Option<culprit_core::telemetry::NativeIdentity>,
    /// Compare everything since this moment (RFC 3339, e.g. a deploy) with the same length of time before it.
    #[arg(long)]
    since: Option<String>,
    /// The recent period as the last N hours: `6h`, `90m` or `2d` (default: the last hour, or since the previous scan).
    #[arg(long, value_parser = parse_hours)]
    recent: Option<f64>,
    /// Runs a query needs in each period before its averages are compared (default 10).
    #[arg(long)]
    min_runs: Option<f64>,
    /// How much slower or faster counts as a change (default 1.5).
    #[arg(long)]
    threshold: Option<f64>,
    /// Skip cloud metrics (CloudWatch, Azure Monitor) when looking for what changed around the periods.
    #[arg(long)]
    no_cloud: bool,
}

impl ChangesArgs {
    fn request(&self) -> culprit_workspace::changes::ChangeRequest {
        culprit_workspace::changes::ChangeRequest {
            workload_population: self.workload_population.clone(),
            since: self.since.clone(),
            recent_hours: self.recent,
            min_executions: self.min_runs,
            threshold: self.threshold,
            cloud: self.no_cloud.then_some(false),
            ..Default::default()
        }
    }
}

/// `--window`: `6h`, `90m`, `2d` or `1d12h`, in minutes (1m to 90d).
pub(crate) fn parse_window_arg(text: &str) -> Result<u32, String> {
    culprit_workspace::window::WindowMinutes::parse(text).map(culprit_workspace::window::WindowMinutes::minutes)
}

/// `--window-days`: whole days (`1..=90`), rejecting zero, negative, non-numeric, or above 90 days.
pub(crate) fn parse_window_days_arg(text: &str) -> Result<u32, String> {
    let trimmed = text.trim();
    let days = trimmed
        .parse::<u32>()
        .map_err(|_| culprit_workspace::window::WindowMinutes::parse(&format!("{trimmed}d")).unwrap_err())?;
    culprit_workspace::window::WindowMinutes::from_days(days)?;
    Ok(days)
}

/// The window a command reads, in minutes: `--window`, else `--window-days` (1..=90 days), else none.
pub(crate) fn resolve_window_minutes(
    window: Option<u32>,
    window_days: Option<u32>,
) -> culprit_core::Result<Option<u32>> {
    let parsed = window
        .map(culprit_workspace::window::WindowMinutes::from_minutes)
        .transpose()
        .map_err(culprit_core::Error::invalid)?;
    culprit_workspace::window::resolve_parsed(parsed, window_days)
        .map(|resolved| resolved.map(culprit_workspace::window::WindowMinutes::minutes))
        .map_err(culprit_core::Error::invalid)
}

/// Resolve already-validated CLI `--window` / `--window-days` arguments into minutes.
#[cfg(test)]
pub(crate) fn window_minutes(window: Option<u32>, window_days: Option<u32>) -> Option<u32> {
    resolve_window_minutes(window, window_days).expect("CLI validated window")
}

fn parse_workload_population(value: &str) -> std::result::Result<culprit_core::telemetry::NativeIdentity, String> {
    let identity = culprit_core::telemetry::NativeIdentity::new(value);
    if identity.is_valid() { Ok(identity) } else { Err(t!("cli.scan.workload_population_invalid")) }
}

/// `6h`, `90m`, `2d`, or a bare number of hours, bounded to 90 days.
pub(crate) fn parse_hours(text: &str) -> Result<f64, String> {
    locks::parse_since(text).map_err(|error| match error.hint {
        Some(hint) => format!("{}. {hint}", error.message),
        None => error.message,
    })
}

#[derive(Subcommand)]
enum Command {
    /// Manage saved connections. Secrets go to the OS keychain; commands refer to connections by name.
    #[command(subcommand)]
    Conn(conn_cmd::ConnCommand),
    /// Microsoft Entra ID sign-ins made with a device code (used when the Azure CLI is missing or signed out).
    #[command(subcommand)]
    Auth(AuthCommand),
    /// One database at a glance: database time and its trend, findings, top queries, waits, health, sessions right
    /// now, deadlocks, indexes, plans and query statistics, each as one plain sentence with the numbers behind it and
    /// the command to run next. Reads the latest scan, and sessions once unless --no-live. Takes a connection or a
    /// saved report file.
    Dashboard(dashboard_cmd::DashboardArgs),
    /// Show the server, what this login can see, and which checks are locked and why.
    Doctor { connection: String },
    #[command(about = culprit_core::t!("incident.cli.about"))]
    Incident(incident_cmd::IncidentArgs),
    #[command(about=culprit_core::t!("window.cli.about"))]
    Window(window_cmd::WindowArgs),
    #[command(about = culprit_core::t!("resources.cli.about"))]
    Resources(resources_cmd::ResourcesArgs),
    /// Take a snapshot, run every check, save the report and print the findings.
    Scan(ScanArgs),
    #[command(subcommand, about = culprit_core::t!("collection.cli.about"))]
    Collect(collect_cmd::CollectCommand),
    #[command(about = culprit_core::t!("native_logs.cli.about"))]
    Logs(logs_cmd::LogsArgs),
    /// Findings from the latest saved report (no database access).
    Findings(FindingsArgs),
    /// One finding in full, with the agent brief.
    Show {
        connection: String,
        finding: String,
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// The heaviest queries from the latest saved report.
    Top(TopArgs),
    /// Show a statement's plan. Estimated plans never execute the statement.
    Explain(ExplainArgs),
    /// Read plans saved by other tools (.sqlplan, EXPLAIN JSON or text) and compare any two plans.
    #[command(subcommand)]
    Plan(plan_cmd::PlanCommand),
    /// Did the fix work? Re-scan and report each finding as fixed, still present or can't tell, plus new findings.
    /// Exits 2 when a finding you named is still present.
    Verify(share_cmd::VerifyArgs),
    /// A scan in a few facts, as JSON for a scheduled job to format and post: what the database looks like, what changed
    /// since the previous digest (new, fixed and worse findings, and lock escalations that happened again), the findings
    /// worth a look, the queries that used the most database time, the index advisor's plan and the deadlocks. Compares
    /// the latest two scans of a connection, or the report files given (no database access).
    Digest(share_cmd::DigestArgs),
    /// A finding (--finding <id>) or the whole latest scan as Markdown for a pull request, or a self-contained HTML page
    /// (--html). Literal values are redacted unless --no-redact; connection names and hosts are never included.
    Export(share_cmd::ExportArgs),
    /// Current sessions, blocking and waits. On non-production connections, --cancel or --kill acts on one session.
    Live(LiveArgs),
    /// Who blocks whom right now: chains under each head blocker, how long, on what, and what to do.
    Blocking { connection: String },
    /// Recent deadlocks, explained: the pattern, both statements and the fix. --file explains a saved one.
    Deadlocks(locks::DeadlocksArgs),
    /// Where database time goes: waits by category with the queries behind each, and pressure signals. --now samples
    /// what the server waits on right now.
    Waits(waits_cmd::WaitsArgs),
    /// Run a statement and print up to --limit rows. Reads run in a read-only transaction; anything that changes data
    /// commits, and on production needs --yes-execute-on-production.
    Run(RunArgs),
    /// Named queries you can rerun: list, show, add, rm, run.
    #[command(subcommand)]
    Saved(SavedCommand),
    /// List every check with the engines and capabilities it needs.
    Checks,
    /// List what a scan reads on each engine: its sources, and the capabilities each delivers to the checks.
    Sources,
    /// Databases, tables, views and columns as the editor's completion sees them (read live, read-only).
    Catalog { connection: String },
    /// What differs between two databases (latest scans): tables, columns, indexes, settings and version, with SQL to align
    /// missing indexes. Each side is a connection name or a saved report file.
    Drift { a: String, b: String },
    /// What changed between two periods: queries that got slower, new ones, ones that got faster or stopped, and the
    /// plan changes behind them. Query Store answers from its intervals; PostgreSQL and MySQL from Culprit's earlier scans.
    Changes(ChangesArgs),
    /// Put a moment on a connection's timeline: `culprit mark shop deploy v1.4.2` (from CI, after a migration). Charts
    /// and `changes` line regressions up with it. --list shows them, --remove <id> takes one off.
    Mark(timeline_cmd::MarkArgs),
    /// What changed around a connection: marks, tables, columns, indexes, procedures, settings, upgrades, restarts and,
    /// for Amazon RDS and Azure databases, throttling. Exact where the database dates it, otherwise between two scans.
    Events(timeline_cmd::PeriodArgs),
    /// What the cloud measured for the server (CloudWatch through `aws`, Azure Monitor through `az`; read-only, with
    /// your own sign-in): CPU, credits, IOPS against limits, latency, and when it held the server back.
    Cloud(timeline_cmd::PeriodArgs),
    /// The index advisor: indexes to add (ordered by the database time of the queries that need them), indexes to
    /// clean up, and tables whose shape costs reads or writes. Takes a connection or a saved report file.
    Indexes { connection: String },
    /// Re-run every check on a saved snapshot or report file, offline. Prints the full report.
    Analyze {
        file: PathBuf,
        /// Name to record as the connection (defaults to the one in the file).
        #[arg(long)]
        connection: Option<String>,
    },
    /// Lint migration or DDL SQL offline against a connection's latest saved snapshot (or a saved report/snapshot file).
    #[command(visible_alias = "check-sql")]
    LintSql(lint_cmd::LintSqlArgs),
    /// Serve Culprit to coding agents over MCP (stdio). Findings, statistics, schema and estimated plans; statements
    /// only on connections with `--agent query` and after approval in the desktop app. Every call is audited.
    Mcp(agents::McpArgs),
    /// What coding agents did through `culprit mcp`, most recent last.
    Audit(agents::AuditArgs),
    /// Set up a repository for coding agents.
    #[command(subcommand)]
    Agent(agents::AgentCommand),
    /// Replace this binary with the latest published release, verified against the release's SHA256SUMS.txt.
    /// --check only says whether a newer release exists. Culprit never checks for updates on its own: no other command
    /// goes online for them.
    Update(update_cmd::UpdateArgs),
}

#[derive(Subcommand)]
enum AuthCommand {
    /// Forget device-code sign-ins: stored refresh tokens and cached access tokens. `az logout` signs the Azure CLI out.
    Logout,
}

#[derive(Args)]
struct ScanArgs {
    connection: String,
    #[command(flatten)]
    captured: scan_capture::CapturedScanArgs,
    /// Days of Query Store history to read.
    #[arg(long, value_parser = parse_window_days_arg, default_value_t = 7)]
    window_days: u32,
    /// How far back to read history, in days, hours or minutes: 6h, 90m, 2d, 1d12h. Instead of --window-days. Query
    /// Store keeps history in intervals (often an hour), so the window starts at the interval its edge falls in.
    #[arg(long, value_parser = parse_window_arg, conflicts_with = "window_days", value_name = "DURATION")]
    window: Option<u32>,
    #[arg(long, value_parser = parse_workload_population, value_name = "ID", help = t!("cli.scan.workload_population"))]
    workload_population: Option<culprit_core::telemetry::NativeIdentity>,
    /// How many of the heaviest queries to keep.
    #[arg(long, default_value_t = 60)]
    top: u32,
    /// How many of the heaviest queries to collect plans for.
    #[arg(long, default_value_t = 25)]
    plans: u32,
    #[arg(long, help = t!("cli.scan.shared_resources"))]
    collect_shared_resources: bool,
    #[arg(long, help = t!("cli.scan.request_memory"))]
    collect_request_memory: bool,
    #[arg(long, help = t!("cli.scan.memory_failures"))]
    collect_memory_failures: bool,
    #[arg(long, help = t!("cli.scan.native_failures"))]
    collect_native_failures: bool,
    #[arg(long, help = t!("cli.scan.session_memory"))]
    collect_session_memory: bool,
    #[arg(long, help = t!("cli.scan.page_wait_targets"))]
    collect_page_wait_targets: bool,
    #[arg(long, help = t!("cli.scan.task_space"))]
    collect_task_space: bool,
    /// Exit with code 3 if any finding is at least this severe (for CI).
    #[arg(long, value_enum)]
    fail_on: Option<SeverityArg>,
    /// Print the whole report, including the snapshot.
    #[arg(long)]
    full: bool,
    /// For a database that keeps no statement history (SQLite): a log the application's framework already writes, read
    /// for the statements and their times, instead of the connection's saved one (`culprit conn set --query-log`).
    /// Rails, Django, Entity Framework Core, Phoenix/Ecto, or JSON lines.
    #[arg(long, value_name = "FILE")]
    query_log: Option<std::path::PathBuf>,
}
impl ScanArgs {
    pub(crate) fn try_snapshot_options(&self) -> culprit_core::Result<SnapshotOptions> {
        let window = resolve_window_minutes(self.window, Some(self.window_days))?
            .unwrap_or_else(|| SnapshotOptions::default().window_in_minutes());
        Ok(SnapshotOptions {
            workload_population: self.workload_population.clone(),
            top_queries: self.top,
            plans: self.plans,
            collect_shared_resources: self.collect_shared_resources,
            collect_request_memory: self.collect_request_memory,
            collect_memory_failures: self.collect_memory_failures,
            collect_native_failures: self.collect_native_failures,
            collect_session_memory: self.collect_session_memory,
            collect_page_wait_targets: self.collect_page_wait_targets,
            collect_task_space: self.collect_task_space,
            ..SnapshotOptions::default()
        }
        .with_window_minutes(window))
    }

    #[cfg(test)]
    fn snapshot_options(&self) -> SnapshotOptions {
        self.try_snapshot_options().expect("CLI validated window")
    }
}

#[derive(Args)]
struct FindingsArgs {
    connection: String,
    /// Read a saved report file instead of the latest one.
    #[arg(long)]
    report: Option<PathBuf>,
    #[arg(long, value_enum)]
    min_severity: Option<SeverityArg>,
}

#[derive(Args)]
struct TopArgs {
    connection: String,
    #[arg(long, value_parser = query_order_parser(), default_value = "time")]
    by: QueryOrder,
    #[arg(short = 'n', long, default_value_t = 15)]
    limit: usize,
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Args)]
struct ExplainArgs {
    connection: String,
    #[arg(long, conflicts_with_all = ["file", "query_id"])]
    sql: Option<String>,
    #[arg(long, conflicts_with = "query_id")]
    file: Option<PathBuf>,
    /// Explain a query from the latest report by its id (its stored plan when the engine keeps one). PostgreSQL ids can
    /// be negative, e.g. --query-id -1973449073115120133.
    #[arg(long, allow_hyphen_values = true)]
    query_id: Option<String>,
    /// With --query-id: a specific stored plan, e.g. one of the plans Query Store kept for the query.
    #[arg(long, requires = "query_id", allow_hyphen_values = true)]
    plan_id: Option<String>,
    /// Execute the statement and report actual rows and timings.
    #[arg(long, conflicts_with = "last_actual")]
    analyze: bool,
    /// With --query-id: the actual plan of the query's last run as SQL Server kept it (2019+, LAST_QUERY_PLAN_STATS).
    /// Never runs the query.
    #[arg(long, requires = "query_id")]
    last_actual: bool,
    /// Test virtual indexes in planner memory without building them (PostgreSQL or YugabyteDB `hypopg`).
    #[arg(long = "with-index", value_name = "CREATE_INDEX_SQL", conflicts_with_all = ["analyze", "last_actual"])]
    with_index: Vec<String>,
    #[arg(long)]
    yes_execute_on_production: bool,
}

#[derive(Subcommand)]
enum SavedCommand {
    /// Saved queries, most recently run first.
    List,
    /// Print one saved query's SQL.
    Show { name: String },
    /// Save (or overwrite) a query under a name.
    Add {
        name: String,
        #[arg(long, conflicts_with = "file")]
        sql: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        /// The connection it runs on by default.
        #[arg(long)]
        connection: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Forget a saved query.
    Rm { name: String },
    /// Run a saved query (on --connection, or the one it was saved for).
    Run {
        name: String,
        #[arg(long)]
        connection: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        yes_execute_on_production: bool,
    },
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("session_signal").args(["cancel", "kill"])))]
struct LiveArgs {
    connection: String,
    /// Stop the statement this session is running; the session stays connected (PostgreSQL, MySQL).
    #[arg(long, value_name = "SESSION", conflicts_with = "kill", requires = "observation")]
    cancel: Option<String>,
    /// End this session; its open transaction rolls back.
    #[arg(long, value_name = "SESSION", requires = "observation")]
    kill: Option<String>,
    #[arg(long, value_name = "FILE", requires = "session_signal", help = t!("cli.live.observation_help"))]
    observation: Option<PathBuf>,
    /// How far along this session's running statement is: per-operator progress on SQL Server, the plan with elapsed
    /// time and command progress on PostgreSQL and MySQL.
    #[arg(long, value_name = "SESSION", conflicts_with_all = ["cancel", "kill"])]
    progress: Option<String>,
    /// With --progress: keep refreshing every second until the statement finishes.
    #[arg(long, requires = "progress")]
    watch: bool,
}

#[derive(Args)]
struct RunArgs {
    connection: String,
    #[arg(long)]
    sql: String,
    #[arg(long, default_value_t = 100)]
    limit: usize,
    #[arg(long)]
    yes_execute_on_production: bool,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum SeverityArg {
    Low,
    Medium,
    #[value(alias = "critical")]
    High,
}

fn query_order_parser() -> impl clap::builder::TypedValueParser<Value = QueryOrder> {
    use clap::builder::{PossibleValuesParser, TypedValueParser};
    PossibleValuesParser::new(QueryOrder::ALL.map(QueryOrder::name)).map(|name| {
        QueryOrder::ALL.into_iter().find(|order| order.name() == name).expect("the parser accepts only query orders")
    })
}

impl From<SeverityArg> for Severity {
    fn from(s: SeverityArg) -> Severity {
        match s {
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
        }
    }
}

pub(crate) const EXIT_FINDINGS: u8 = 3;

fn writes_markdown(command: &Command) -> bool {
    matches!(
        command,
        Command::Dashboard(_)
            | Command::Scan(_)
            | Command::Findings(_)
            | Command::Show { .. }
            | Command::Analyze { .. }
            | Command::Verify(_)
            | Command::Export(_)
            | Command::Plan(plan_cmd::PlanCommand::Export { .. })
            | Command::LintSql(_)
    )
}

fn writes_sarif(command: &Command) -> bool {
    matches!(
        command,
        Command::Scan(_) | Command::Findings(_) | Command::Analyze { .. } | Command::LintSql(_) | Command::Drift { .. }
    )
}

const CLI_MAIN_STACK_BYTES: usize = 8 * 1024 * 1024;

fn main() -> ExitCode {
    run_on_cli_stack(|| {
        update_cmd::remove_stale_old();
        let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
        entrypoint(Cli::parse(), roster)
    })
}

fn run_on_cli_stack<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let handle = std::thread::Builder::new()
        .name("culprit-main".into())
        .stack_size(CLI_MAIN_STACK_BYTES)
        .spawn(work)
        .expect("spawn CLI main thread");
    match handle.join() {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

fn entrypoint(cli: Cli, roster: std::sync::Arc<culprit_core::Roster>) -> ExitCode {
    let format = match (cli.json, cli.format) {
        (true, _) => Format::Json,
        (false, Some(f)) => f,
        (false, None) if std::io::stdout().is_terminal() => Format::Text,
        _ => Format::Json,
    };
    let out = Out::new(format);
    let language = match cli.lang.as_deref().filter(|_| format != Format::Json) {
        Some(code) => match culprit_core::i18n::LanguageContext::try_new(code) {
            Some(language) => language,
            None => {
                // A language Culprit doesn't have: English, with a word on stderr (the output itself stays clean).
                let known: Vec<String> = culprit_core::i18n::languages().iter().map(|l| l.code.clone()).collect();
                eprintln!("{}", t!("cli.no_language", code = format!("{code:?}"), known = known.join(", ")));
                culprit_core::i18n::LanguageContext::english()
            }
        },
        None => culprit_core::i18n::LanguageContext::english(),
    };
    language.run(|| {
        // Markdown is written by the commands whose output is meant for a pull request or a ticket; elsewhere it would be
        // plain text under a Markdown label.
        if format == Format::Md && !writes_markdown(&cli.command) {
            if let Command::Conn(conn_cmd::ConnCommand::Add(args)) = &cli.command
                && let Some(warning) = args.argv_password_warning(None)
            {
                out.warning(&warning);
            }
            out.error(&Error::invalid(t!("cli.no_markdown")).with_hint(t!("cli.no_markdown_hint")));
            return ExitCode::FAILURE;
        }
        if format == Format::Sarif && !writes_sarif(&cli.command) {
            out.error(&Error::invalid(t!("cli.no_sarif")).with_hint(t!("cli.no_sarif_hint")));
            return ExitCode::FAILURE;
        }
        let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                out.error(&Error::internal(e.to_string()));
                return ExitCode::FAILURE;
            }
        };
        match runtime.block_on(language.run_async(run(cli.command, &out, roster))) {
            Ok(code) => ExitCode::from(code),
            Err(e) => {
                out.operation_error(&e);
                ExitCode::FAILURE
            }
        }
    })
}

async fn run(command: Command, out: &Out, roster: std::sync::Arc<culprit_core::Roster>) -> culprit_core::Result<u8> {
    // Needs no workspace, so an update works even when the configuration can't be read.
    if let Command::Update(args) = command {
        return command_task(|| update_cmd::run(args, out)).await;
    }
    if let Command::Collect(command) = command {
        return command_task(|| collect_cmd::run(command, out, roster)).await;
    }
    if let Command::Logs(args) = command {
        return command_task(|| logs_cmd::run(args, out)).await;
    }
    if let Command::Resources(args) = command {
        return command_task(|| resources_cmd::run(args, out, roster)).await;
    }
    if let Command::Incident(args) = command {
        return command_task(|| incident_cmd::run(args, out, roster)).await;
    }
    if let Command::Window(args) = command {
        return command_task(|| window_cmd::run(args, out, roster)).await;
    }
    let mut ws = Workspace::open(roster)?;
    // A device-code sign-in needs a person to read the code; scripts and agents get an error with a hint instead.
    if std::io::stderr().is_terminal() && !matches!(&command, Command::Collect(_)) {
        ws = ws.with_sign_in_handler(std::sync::Arc::new(|event| match event {
            SignInEvent::Code { prompt } => {
                eprintln!("{}", t!("cli.sign_in.code", uri = &prompt.verification_uri, code = &prompt.user_code))
            }
            SignInEvent::Done => eprintln!("{}", t!("cli.sign_in.done")),
            SignInEvent::Failed { message } => eprintln!("{message}"),
        }));
    }
    dispatch(command, ws, out).await
}

type CommandTask<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = culprit_core::Result<u8>> + 'a>>;

/// Construct only the selected operation, outside the caller's async frame and polling stack.
fn command_task<'a, F>(factory: impl FnOnce() -> F) -> CommandTask<'a>
where
    F: std::future::Future<Output = culprit_core::Result<u8>> + 'a,
{
    Box::pin(factory())
}

/// Poll only the selected command's frame; unrelated commands must not consume its caller's stack.
fn dispatch<'a>(command: Command, ws: Workspace, out: &'a Out) -> CommandTask<'a> {
    match command {
        Command::Conn(c) => Box::pin(async move { conn_cmd::run(&ws, c, out).await }),
        Command::Auth(AuthCommand::Logout) => Box::pin(async move {
            let removed = ws.sign_out()?;
            out.done(&t!("cli.sign_out", n = removed, count = removed.to_string()));
            Ok(0)
        }),
        Command::Dashboard(args) => Box::pin(async move { dashboard_cmd::run(&ws, args, out).await }),
        Command::Doctor { connection } => Box::pin(async move { commands::doctor(&ws, &connection, out).await }),
        Command::Window(_) => {
            Box::pin(async move { unreachable!("archive window dispatch precedes workspace creation") })
        }
        Command::Incident(_) => {
            Box::pin(async move { unreachable!("archive incident dispatch precedes workspace creation") })
        }
        Command::Resources(_) => {
            Box::pin(async move { unreachable!("archive resources dispatch precedes workspace creation") })
        }
        Command::Scan(args) => Box::pin(async move { commands::scan(&ws, args, out).await }),
        Command::Collect(_) => Box::pin(async move { unreachable!("collection dispatch precedes workspace creation") }),
        Command::Logs(_) => Box::pin(async move { unreachable!("local log dispatch precedes workspace creation") }),
        Command::Findings(args) => Box::pin(async move { commands::findings(&ws, args, out) }),
        Command::Show { connection, finding, report } => {
            Box::pin(async move { commands::show(&ws, connection, finding, report, out) })
        }
        Command::Top(args) => Box::pin(async move { commands::top(&ws, args, out) }),
        Command::Explain(args) => Box::pin(async move { commands::explain(&ws, args, out).await }),
        Command::Plan(command) => Box::pin(async move { plan_cmd::run(&ws, command, out).await }),
        Command::Waits(args) => Box::pin(async move { waits_cmd::run(&ws, args, out).await }),
        Command::Verify(args) => Box::pin(async move { share_cmd::verify(&ws, args, out).await }),
        Command::Digest(args) => Box::pin(async move { share_cmd::digest(&ws, args, out) }),
        Command::Export(args) => Box::pin(async move { share_cmd::export(&ws, args) }),
        Command::Live(args) => Box::pin(async move { live_cmd::run(&ws, args, out).await }),
        Command::Blocking { connection } => Box::pin(async move { locks::blocking(&ws, &connection, out).await }),
        Command::Deadlocks(args) => Box::pin(async move { locks::deadlocks(&ws, args, out).await }),
        Command::Run(args) => Box::pin(async move { commands::run_query(&ws, args, out).await }),
        Command::Saved(command) => Box::pin(async move { commands::saved(&ws, command, out).await }),
        Command::Catalog { connection } => Box::pin(async move { commands::catalog(&ws, &connection, out).await }),
        Command::Checks => Box::pin(async move {
            out.checks_in(&ws.checks(), ws.roster())?;
            Ok(0)
        }),
        Command::Sources => Box::pin(async move {
            let engines = ws.roster().engines().map(|e| (e, culprit_workspace::registry::sources(e.id())));
            out.sources(&engines.collect::<Vec<_>>());
            Ok(0)
        }),
        Command::Drift { a, b } => Box::pin(async move { commands::drift(&ws, a, b, out) }),
        Command::Changes(args) => Box::pin(async move { commands::changes(&ws, args, out).await }),
        Command::Mark(args) => Box::pin(async move { timeline_cmd::mark(&ws, args, out) }),
        Command::Events(args) => Box::pin(async move { timeline_cmd::events(&ws, args, out).await }),
        Command::Cloud(args) => Box::pin(async move { timeline_cmd::cloud(&ws, args, out).await }),
        Command::Indexes { connection } => Box::pin(async move { commands::indexes(&ws, connection, out) }),
        Command::Analyze { file, connection } => Box::pin(async move { commands::analyze(&ws, file, connection, out) }),
        Command::LintSql(args) => Box::pin(async move { lint_cmd::run(&ws, args, out) }),
        Command::Mcp(args) => Box::pin(async move { agents::mcp(ws, args).await }),
        Command::Audit(args) => Box::pin(async move { agents::audit(&ws, args, out) }),
        Command::Agent(command) => command_task(move || async move { agents::agent(&ws, command, out).await }),
        Command::Update(_) => Box::pin(async move { unreachable!("an update is run before the workspace opens") }),
    }
}

pub(crate) fn fail_code(report: &Report, fail_on: Option<SeverityArg>) -> u8 {
    let Some(threshold) = fail_on.map(Severity::from) else { return 0 };
    if report.findings.iter().any(|f| f.severity >= threshold) { EXIT_FINDINGS } else { 0 }
}

pub(crate) fn load(ws: &Workspace, connection: &str, path: Option<&PathBuf>) -> culprit_core::Result<Report> {
    select_report_source(ws, connection, path.map(PathBuf::as_path))?.read(ws, connection)
}

pub(crate) enum ReportSource<'a> {
    File(&'a std::path::Path),
    Saved(Box<culprit_workspace::LocalSavedReport<'a>>),
    Alias,
}

impl ReportSource<'_> {
    pub(crate) fn read(self, ws: &Workspace, connection: &str) -> culprit_core::Result<Report> {
        match self {
            Self::File(path) => ws.analyze_file(path),
            Self::Saved(source) => source.report()?.ok_or_else(|| no_saved_report(connection)),
            Self::Alias => ws.latest_report(connection, None)?.ok_or_else(|| no_saved_report(connection)),
        }
    }
}

pub(crate) fn select_report_source<'a>(
    ws: &'a Workspace,
    connection: &'a str,
    path: Option<&'a std::path::Path>,
) -> culprit_core::Result<ReportSource<'a>> {
    if let Some(path) = path {
        return Ok(ReportSource::File(path));
    }
    if connection.to_ascii_lowercase().ends_with(".json") {
        let report_path = std::path::Path::new(connection);
        if report_path.is_absolute() || report_path.components().count() > 1 {
            return Ok(ReportSource::File(report_path));
        }
        return Ok(ws
            .local_saved_report(connection)?
            .map_or_else(|| ReportSource::File(report_path), |source| ReportSource::Saved(Box::new(source))));
    }
    Ok(ReportSource::Alias)
}

pub(crate) fn no_saved_report(connection: &str) -> Error {
    Error::not_found(t!("engine.no_saved_report", name = connection))
        .with_hint(t!("engine.scan_first", name = connection))
}

#[cfg(test)]
#[path = "../../../dev/test_workspace.rs"]
mod test_home;

#[cfg(test)]
mod test_process;

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[test]
    fn unrelated_commands_do_not_retain_background_collection_state_on_their_stack() {
        let out = Out::new(Format::Json);
        let request = run(Command::Checks, &out, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let bytes = std::mem::size_of_val(&request);
        assert!(bytes <= 4096, "command entry retains {bytes} inline bytes; only the selected handler owns its state");
    }

    const CHILD_MARKER: &str = "CULPRIT_TEST_SMALL_MAIN_STACK";
    const STACK_FIXTURE: &str = "stack-fixture";
    const CHILD_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

    #[allow(clippy::disallowed_types, reason = "test fixture spawns a child process")]
    fn child_command(home: &test_home::Home, test: &str) -> std::process::Command {
        let mut command = home.command(std::env::current_exe().unwrap());
        command.args(["--exact", test, "--ignored", "--nocapture"]);
        command
    }

    #[allow(clippy::disallowed_types, reason = "test fixture spawns a child process")]
    fn set_up_child(home: &test_home::Home, test: &str) -> std::process::Command {
        std::fs::write(home.0.join(STACK_FIXTURE), STACK_FIXTURE).unwrap();
        let mut command = child_command(home, test);
        command.env(CHILD_MARKER, &home.0);
        command
    }

    fn require_fixture_home() -> PathBuf {
        let home = std::env::var_os("CULPRIT_HOME").map(PathBuf::from).unwrap_or_default();
        assert!(
            home.is_absolute()
                && std::env::var_os(CHILD_MARKER).as_deref() == Some(home.as_os_str())
                && matches!(std::env::var("CULPRIT_KEYCHAIN").as_deref(), Ok("off"))
                && std::fs::symlink_metadata(&home).is_ok_and(|entry| entry.is_dir())
                && std::fs::read_to_string(home.join(STACK_FIXTURE)).as_deref().is_ok_and(|s| s == STACK_FIXTURE),
            "this fixture requires a private test home with the keychain off"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&home).unwrap().permissions().mode() & 0o077, 0);
        }
        home
    }

    #[test]
    fn saved_report_commands_succeed_when_main_thread_has_windows_one_mib_stack() {
        let home = test_home::home("small-main-stack");
        let mut command = set_up_child(&home, "tests::saved_report_small_stack_fixture");
        let (output, timed_out) =
            test_process::CapturedChild::spawn(&mut command, &home.0).unwrap().wait(CHILD_WAIT).unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !timed_out && output.status.success() && stdout.contains("1 passed"),
            "small-stack commands in the empty home failed (timed out: {timed_out}):\n{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn inherited_stack_marker_cannot_open_the_default_workspace() {
        let home = test_home::home("inherited-stack-marker");
        let config = home.0.join("config");
        let default = config.join("culprit");
        std::fs::create_dir_all(&default).unwrap();
        let store = default.join("connections.toml");
        let canary = "deliberately malformed = [";
        std::fs::write(&store, canary).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&default, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut command = home.command(std::env::current_exe().unwrap());
        command
            .args(["--exact", "tests::saved_report_commands_succeed_when_main_thread_has_windows_one_mib_stack"])
            .env(CHILD_MARKER, "")
            .env_remove("CULPRIT_HOME")
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_DATA_HOME", home.0.join("data"))
            .env("HOME", &home.0)
            .env("USERPROFILE", &home.0)
            .env("APPDATA", &config)
            .env("LOCALAPPDATA", home.0.join("data"));
        let (output, timed_out) =
            test_process::CapturedChild::spawn(&mut command, &home.0).unwrap().wait(CHILD_WAIT).unwrap();
        assert!(!timed_out && output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        assert_eq!(std::fs::read_to_string(&store).unwrap(), canary);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(default).unwrap().permissions().mode() & 0o777, 0o755);
        }

        let direct = test_home::home("direct-stack-child");
        let mut command = child_command(&direct, "tests::saved_report_small_stack_fixture");
        command.env(CHILD_MARKER, "").env_remove("CULPRIT_HOME").env_remove("CULPRIT_KEYCHAIN");
        let (output, timed_out) =
            test_process::CapturedChild::spawn(&mut command, &direct.0).unwrap().wait(CHILD_WAIT).unwrap();
        assert!(!timed_out && !output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("this fixture requires a private test home"));
    }

    #[test]
    fn child_deadline_preserves_output_and_reaps_the_stalled_fixture() {
        let home = test_home::home("stalled-child");
        let mut command = set_up_child(&home, "tests::stalled_stack_fixture");
        let mut child = test_process::CapturedChild::spawn(&mut command, &home.0).unwrap();
        let deadline = std::time::Instant::now() + CHILD_WAIT;
        while !home.0.join("entered").exists() {
            assert!(std::time::Instant::now() < deadline && !child.exited().unwrap(), "fixture did not enter");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let (output, timed_out) = child.wait(std::time::Duration::ZERO).unwrap();
        assert!(timed_out && !output.status.success());
        assert!(child.exited().unwrap());
        assert!(String::from_utf8_lossy(&output.stdout).contains("stalled fixture stdout"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("stalled fixture stderr"));
    }

    #[test]
    #[ignore = "child of the isolated deadline regression"]
    fn stalled_stack_fixture() {
        use std::io::Write;
        let home = require_fixture_home();
        println!("stalled fixture stdout");
        eprintln!("stalled fixture stderr");
        std::io::stdout().flush().unwrap();
        std::fs::write(home.join("entered"), b"ready").unwrap();
        loop {
            std::thread::park();
        }
    }

    #[test]
    #[ignore = "child of the isolated one-MiB stack regression"]
    fn saved_report_small_stack_fixture() {
        require_fixture_home();
        let report = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/pg-demo.report.json");
        let report_str = report.display().to_string();
        std::thread::Builder::new()
            .name("windows-1mib-main".into())
            .stack_size(1024 * 1024)
            .spawn(move || {
                run_on_cli_stack(move || {
                    let cli =
                        Cli::try_parse_from(["culprit", "--format", "text", "lint-sql", "x", "--report", &report_str])
                            .unwrap();
                    let out = Out::new(Format::Text);
                    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
                    let err = runtime
                        .block_on(run(
                            cli.command,
                            &out,
                            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
                        ))
                        .unwrap_err();
                    assert!(err.message.contains("--sql"), "{err:?}");

                    let cli = Cli::try_parse_from(["culprit", "--format", "json", "findings", &report_str]).unwrap();
                    assert_eq!(
                        entrypoint(cli, std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
                        ExitCode::SUCCESS
                    );

                    let cli = Cli::try_parse_from(["culprit", "--format", "text", "dashboard", &report_str]).unwrap();
                    assert_eq!(
                        entrypoint(cli, std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
                        ExitCode::SUCCESS
                    );
                });
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn ssh_connection_flags_parse_and_cannot_silently_drop_an_incomplete_route() {
        let cli = Cli::try_parse_from([
            "culprit",
            "conn",
            "add",
            "shop",
            "--url",
            "postgres://app@db/shop",
            "--ssh",
            "reader@bastion",
            "--ssh-port",
            "2222",
            "--ssh-key",
            "key with spaces",
        ])
        .unwrap();
        let Command::Conn(conn_cmd::ConnCommand::Add(args)) = cli.command else { panic!("connection add") };
        let ssh = args.ssh.config().unwrap();
        assert_eq!(ssh.destination, "reader@bastion");
        assert_eq!(ssh.port, Some(2222));
        assert_eq!(ssh.identity_file.as_deref(), Some("key with spaces"));
        for args in [vec!["--ssh-key", "key"], vec!["--ssh-port", "2222"], vec!["--ssh", "bastion", "--ssh-port", "0"]]
        {
            let mut command = vec!["culprit", "conn", "add", "shop", "--url", "postgres://app@db/shop"];
            command.extend(args);
            assert!(Cli::try_parse_from(command).is_err());
        }
        assert!(Cli::try_parse_from(["culprit", "conn", "set", "shop", "--ssh", "bastion"]).is_ok());
        assert!(Cli::try_parse_from(["culprit", "conn", "set", "shop", "--no-ssh"]).is_ok());
        assert!(Cli::try_parse_from(["culprit", "conn", "set", "shop", "--ssh", "bastion", "--no-ssh"]).is_err());
    }

    #[test]
    fn saved_file_findings_apply_current_health_rules_without_rewriting_the_file() {
        let dir = std::env::temp_dir().join(format!("culprit-file-reading-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ws = Workspace::open_in(&dir, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/pg-demo.report.json");
        let mut report = ws.analyze_file(&fixture).unwrap();
        let signal =
            report.snapshot.pressure.as_mut().unwrap().signals.iter_mut().find(|s| s.key == "cache-hit").unwrap();
        signal.status = culprit_core::SignalStatus::Bad;
        signal.healthy = Some("Legacy cache threshold".into());
        let path = dir.join("saved.json");
        let bytes = serde_json::to_vec(&report).unwrap();
        std::fs::write(&path, &bytes).unwrap();

        let reopened = load(&ws, "unused", Some(&path)).unwrap();
        let signal = reopened
            .snapshot
            .pressure
            .as_ref()
            .unwrap()
            .signal(&culprit_model::MetricKey::from_static("cache-hit"))
            .unwrap();
        assert_eq!(signal.status, culprit_core::SignalStatus::Info);
        assert!(signal.healthy.as_deref().unwrap().contains("ratio alone"));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn scan_args(args: &[&str]) -> Result<ScanArgs, clap::Error> {
        let cli = Cli::try_parse_from([&["culprit", "scan", "shop"], args].concat())?;
        match cli.command {
            Command::Scan(scan) => Ok(scan),
            _ => unreachable!("parsed as scan"),
        }
    }

    #[test]
    fn scan_takes_a_window_in_hours() {
        let scan = scan_args(&["--window", "6h"]).expect("6h parses");
        assert_eq!(scan.window, Some(360));
        assert_eq!(window_minutes(scan.window, Some(scan.window_days)), Some(360));
        // Without --window, --window-days (or its default of 7) is the window, as before.
        let scan = scan_args(&["--window-days", "2"]).expect("days parse");
        assert_eq!(window_minutes(scan.window, Some(scan.window_days)), Some(2 * culprit_core::MINUTES_PER_DAY));
        let scan = scan_args(&[]).expect("defaults parse");
        assert_eq!(window_minutes(scan.window, Some(scan.window_days)), Some(7 * culprit_core::MINUTES_PER_DAY));
    }

    #[test]
    fn scan_workload_population_preserves_the_exact_source_id_and_other_scan_options() {
        use culprit_core::telemetry::NativeIdentity;
        assert!(scan_args(&[]).unwrap().snapshot_options().workload_population.is_none());
        let scan =
            scan_args(&["--workload-population", "7", "--window", "6h", "--top", "20", "--plans", "3", "--full"])
                .unwrap();
        let options = scan.snapshot_options();
        assert_eq!(options.workload_population, Some(NativeIdentity::new("7")));
        assert_eq!(options.window_minutes, 360);
        assert_eq!(options.top_queries, 20);
        assert_eq!(options.plans, 3);
        assert!(scan.full);
        for id in ["0007", "native-group-7"] {
            assert_eq!(
                scan_args(&["--workload-population", id]).unwrap().snapshot_options().workload_population,
                Some(NativeIdentity::new(id)),
                "only the source can interpret its exact IDs"
            );
        }
    }

    #[test]
    fn changes_carries_the_exact_workload_population_to_the_comparison_request() {
        let cli = Cli::try_parse_from([
            "culprit",
            "changes",
            "shop",
            "--workload-population",
            "native-group-7",
            "--recent",
            "6h",
            "--no-cloud",
        ])
        .unwrap();
        let Command::Changes(args) = cli.command else { panic!("parsed changes") };
        let request = args.request();
        assert_eq!(request.workload_population, Some(culprit_core::telemetry::NativeIdentity::new("native-group-7")));
        assert_eq!(request.recent_hours, Some(6.0));
        assert_eq!(request.cloud, Some(false));
        assert!(Cli::try_parse_from(["culprit", "changes", "shop", "--workload-population", "bad\nidentity"]).is_err());
    }

    #[test]
    fn workload_population_rejects_invalid_arguments_and_never_changes_cached_report_commands() {
        for args in [
            vec!["--workload-population"],
            vec!["--workload-population", ""],
            vec!["--workload-population", "bad\nidentity"],
            vec!["--workload-population", "7", "--workload-population", "1"],
        ] {
            assert!(scan_args(&args).is_err(), "{args:?}");
        }
        assert!(scan_args(&["--workload-population", &"x".repeat(4097)]).is_err());
        for command in ["dashboard", "waits", "top", "findings"] {
            assert!(Cli::try_parse_from(["culprit", command, "shop", "--workload-population", "7"]).is_err());
        }
        assert!(Cli::try_parse_from(["culprit", "findings", "shop", "--report", "exact-report.json"]).is_ok());
    }
    #[test]
    fn scan_shared_resource_reads_require_an_explicit_flag_and_preserve_other_options() {
        assert!(!scan_args(&[]).unwrap().snapshot_options().collect_shared_resources);
        let scan = scan_args(&["--collect-shared-resources", "--window", "6h", "--top", "20", "--plans", "3"]).unwrap();
        let options = scan.snapshot_options();
        assert!(options.collect_shared_resources);
        assert_eq!(options.window_minutes, 360);
        assert_eq!(options.top_queries, 20);
        assert_eq!(options.plans, 3);
    }
    #[test]
    fn scan_request_memory_reads_are_explicit_and_independent_of_shared_resource_reads() {
        assert!(!scan_args(&[]).unwrap().snapshot_options().collect_request_memory);
        let options = scan_args(&["--collect-request-memory", "--window", "6h"]).unwrap().snapshot_options();
        assert!(options.collect_request_memory);
        assert!(!options.collect_shared_resources);
        assert_eq!(options.window_minutes, 360);
        let options =
            scan_args(&["--collect-request-memory", "--collect-shared-resources"]).unwrap().snapshot_options();
        assert!(options.collect_request_memory && options.collect_shared_resources);
    }

    #[test]
    fn retained_memory_failure_reads_require_their_own_explicit_selection() {
        assert!(!scan_args(&[]).unwrap().snapshot_options().collect_memory_failures);
        let options =
            scan_args(&["--collect-shared-resources", "--collect-request-memory"]).unwrap().snapshot_options();
        assert!(!options.collect_memory_failures);
        let options = scan_args(&["--collect-memory-failures", "--window", "6h"]).unwrap().snapshot_options();
        assert!(options.collect_memory_failures);
        assert!(!options.collect_shared_resources && !options.collect_request_memory);
        assert_eq!(options.window_minutes, 360);
    }

    #[test]
    fn task_space_reads_are_an_independent_explicit_scan_selection() {
        assert!(!scan_args(&[]).unwrap().snapshot_options().collect_task_space);
        for flag in ["--collect-request-memory", "--collect-page-wait-targets", "--collect-shared-resources"] {
            assert!(!scan_args(&[flag]).unwrap().snapshot_options().collect_task_space);
        }
        let options = scan_args(&["--collect-task-space", "--window", "6h"]).unwrap().snapshot_options();
        assert!(options.collect_task_space);
        assert!(
            !options.collect_request_memory && !options.collect_page_wait_targets && !options.collect_shared_resources
        );
        assert_eq!(options.window_minutes, 360);
    }

    #[test]
    fn scan_refuses_a_window_given_twice_or_badly() {
        let both = scan_args(&["--window", "6h", "--window-days", "2"]).err().expect("conflict");
        assert_eq!(both.kind(), clap::error::ErrorKind::ArgumentConflict);
        let garbage = scan_args(&["--window", "6"]).err().expect("no unit");
        assert!(garbage.to_string().contains("isn't a window"), "{garbage}");
    }

    #[test]
    fn dashboard_and_waits_take_a_window_too() {
        let cli = Cli::try_parse_from(["culprit", "dashboard", "shop", "--window", "90m"]).expect("dashboard");
        let Command::Dashboard(dashboard) = cli.command else { unreachable!("parsed as dashboard") };
        assert_eq!(window_minutes(dashboard.window, dashboard.window_days), Some(90));
        let cli = Cli::try_parse_from(["culprit", "waits", "shop", "--window", "1d12h"]).expect("waits");
        let Command::Waits(waits) = cli.command else { unreachable!("parsed as waits") };
        assert_eq!(window_minutes(waits.window, waits.window_days), Some(36 * 60));
        assert!(Cli::try_parse_from(["culprit", "waits", "shop", "--window", "6h", "--window-days", "1"]).is_err());
    }

    #[test]
    fn cli_windows_and_since_enforce_the_shared_ninety_day_ceiling_table() {
        for (days, expected) in [(1, culprit_core::MINUTES_PER_DAY), (90, culprit_core::MAX_WINDOW_MINUTES)] {
            let scan = scan_args(&["--window-days", &days.to_string()]).expect("days parse");
            assert_eq!(window_minutes(scan.window, Some(scan.window_days)), Some(expected), "days={days}");
            assert_eq!(scan.snapshot_options().window_in_minutes(), expected, "snapshot days={days}");
        }
        for rejected in ["0", "-1", "91", &u32::MAX.to_string()] {
            assert!(scan_args(&["--window-days", rejected]).is_err(), "scan --window-days {rejected}");
            assert!(
                Cli::try_parse_from(["culprit", "dashboard", "shop", "--window-days", rejected]).is_err(),
                "dashboard --window-days {rejected}"
            );
            assert!(
                Cli::try_parse_from(["culprit", "waits", "shop", "--window-days", rejected]).is_err(),
                "waits --window-days {rejected}"
            );
        }
        assert_eq!(parse_window_arg("90d"), Ok(culprit_core::MAX_WINDOW_MINUTES));
        for rejected in ["0m", "90d1m", "999999d", "1e100d"] {
            assert!(parse_window_arg(rejected).is_err(), "window={rejected}");
        }
        assert_eq!(parse_hours("90d"), Ok(culprit_workspace::window::MAX_SINCE_HOURS));
        for rejected in ["0m", "0h", "-1h", "NaN", "91d", "999999d", "1e100d"] {
            assert!(parse_hours(rejected).is_err(), "since={rejected}");
        }
    }
}
