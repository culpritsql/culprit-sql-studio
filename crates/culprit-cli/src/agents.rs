//! Commands for coding agents: the MCP server, per-connection agent access, the audit log and `agent init`.

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Subcommand};
use culprit_model::{
    Environment,
    error::{Error, Result},
};
use culprit_workspace::{AgentAccess, AuditOutcome, ConnectionEdit, Workspace};
use serde_json::json;

use crate::output::{Format, Out};

#[cfg(test)]
mod incident_tests;
#[cfg(test)]
mod local_capture_tests;
pub mod triage_cmd;

#[derive(Args)]
pub struct McpArgs {
    /// Expose only this native connection (repeatable); unavailable with --warehouse-evidence.
    #[arg(long = "connection", value_name = "NAME", help=culprit_model::t!("mcp.warehouse.native_connections"))]
    pub connections: Vec<String>,
    #[arg(long, value_name = "DIRECTORY", help=culprit_model::t!("mcp.local_capture.outbox"))]
    pub evidence_outbox: Option<PathBuf>,
    #[arg(long, value_name = "FILE", conflicts_with = "connections", help=culprit_model::t!("mcp.incident.warehouse_config"))]
    pub warehouse_evidence: Option<PathBuf>,
}

#[derive(Args)]
pub struct AuditArgs {
    /// How many of the most recent entries to show.
    #[arg(long, default_value_t = 50)]
    pub limit: usize,
}

#[derive(Subcommand)]
pub enum AgentCommand {
    /// Teach the coding agents in a repository to use Culprit: an AGENTS.md section, a Claude Code skill and an
    /// `.mcp.json` entry. Safe to re-run; writes no findings, host names or secrets.
    Init(InitArgs),
    #[command(about = culprit_model::t!("agent.triage.about"))]
    TriageWarehouse(triage_cmd::TriageWarehouseArgs),
}

#[derive(Args)]
pub struct InitArgs {
    /// The repository to write into.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
    /// Name this connection in the instructions and limit the MCP server to it (repeatable).
    #[arg(long = "connection", value_name = "NAME")]
    pub connections: Vec<String>,
    /// Don't register the MCP server in `.mcp.json`.
    #[arg(long)]
    pub no_mcp: bool,
}

#[derive(Args)]
#[command(
    group = clap::ArgGroup::new("change").required(true).multiple(true).args(["agent", "env", "query_log", "no_query_log", "ssh", "no_ssh"])
)]
pub struct SetArgs {
    pub name: String,
    #[command(flatten)]
    pub ssh: crate::ssh::SshArgs,
    /// Stop using the saved SSH jump host; keep the database endpoint and authentication.
    #[arg(long, conflicts_with = "ssh")]
    pub no_ssh: bool,
    /// What coding agents may do through `culprit mcp`: off (hidden), stats (findings, statistics, schema, estimated
    /// plans; the default), query (also read-only statements, each approved in the desktop app).
    #[arg(long, value_parser = agent_permissions())]
    pub agent: Option<AgentAccess>,
    /// The connection's environment. Production refuses session kills and asks before anything that changes data.
    #[arg(long, value_parser = crate::arguments::environments())]
    pub env: Option<Environment>,
    /// For a database that keeps no statement history (SQLite): the log the application's framework writes, read on
    /// every scan. Rails, Django, Entity Framework Core, Phoenix/Ecto, or JSON lines.
    #[arg(long, value_name = "FILE", conflicts_with = "no_query_log")]
    pub query_log: Option<std::path::PathBuf>,
    /// Stop reading the saved query log.
    #[arg(long)]
    pub no_query_log: bool,
}

fn agent_permissions() -> impl clap::builder::TypedValueParser<Value = AgentAccess> {
    crate::arguments::choices(
        [AgentAccess::Off, AgentAccess::Stats, AgentAccess::Query].map(|value| (value.label(), value)),
    )
}

fn check_saved_names(ws: &Workspace, names: &[String]) -> Result<()> {
    let connections = ws.connections();
    for name in names {
        connections.id(name)?;
    }
    Ok(())
}

/// Serve MCP on stdin/stdout. Diagnostics go to stderr only; stdout belongs to the protocol.
pub async fn mcp(ws: Workspace, args: McpArgs) -> Result<u8> {
    culprit_mcp::serve_stdio(mcp_server(ws, args)?).await?;
    Ok(0)
}

pub(crate) fn mcp_server(ws: Workspace, args: McpArgs) -> Result<culprit_mcp::CulpritMcp> {
    let tool_mode = if args.warehouse_evidence.is_some() {
        if !args.connections.is_empty() {
            return Err(Error::invalid(culprit_model::t!("mcp.warehouse.native_selection")));
        }
        culprit_mcp::ToolMode::EvidenceOnly
    } else {
        culprit_mcp::ToolMode::Standard
    };
    let options = culprit_mcp::Options { tool_mode, connections: args.connections, ..Default::default() };
    let roster = ws.shared_roster();
    let mut server = culprit_mcp::CulpritMcp::new(Arc::new(ws), options);
    if let Some(directory) = args.evidence_outbox {
        let reader = culprit_workspace::OutboxCaptureReader::directory(
            directory,
            culprit_native_collector::collector::outbox::CompletedCaptureBudget::default(),
            roster.clone(),
        )?;
        server = server.with_local_captures(Arc::new(reader));
    }
    if let Some(path) = args.warehouse_evidence {
        let config = culprit_workspace::evidence::EvidenceConfig::from_file(&path)?;
        let reader = Arc::new(culprit_workspace::evidence::builtin_runtime(roster).evidence(&config)?);
        server = server
            .with_warehouse(Arc::new(culprit_mcp::WarehouseDelegation::read_only(reader.clone()).with_fleet(reader)));
    }
    Ok(server)
}

pub fn set(ws: &Workspace, args: SetArgs, out: &Out) -> Result<u8> {
    let change_ssh = args.no_ssh || args.ssh.ssh.is_some();
    let change_log = args.query_log.is_some() || args.no_query_log;
    let edits = [
        change_ssh.then(|| ConnectionEdit::Ssh(args.ssh.config())),
        args.env.map(ConnectionEdit::Environment),
        change_log.then_some(ConnectionEdit::QueryLog(args.query_log.as_deref())),
        args.agent.map(ConnectionEdit::AgentAccess),
    ];
    let info = ws.connections().apply_edits(&args.name, edits.into_iter().flatten())?;
    let mut messages = Vec::new();
    if change_ssh {
        messages.push(match &info.ssh {
            Some(ssh) => culprit_model::t!("cli.set.ssh", name = &info.name, destination = &ssh.destination),
            None => culprit_model::t!("cli.set.no_ssh", name = &info.name),
        });
    }
    if args.env.is_some() {
        let environment = crate::output::environment_word(info.environment);
        messages.push(culprit_model::t!("cli.set.environment", name = &info.name, environment = environment));
    }
    if change_log {
        messages.push(match &info.query_log {
            Some(path) => culprit_model::t!("cli.set.query_log", name = &info.name, log = path),
            None => culprit_model::t!("cli.set.no_query_log", name = &info.name),
        });
    }
    if args.agent.is_some() {
        messages.push(match info.agent_access {
            AgentAccess::Off => culprit_model::t!("cli.set.agent_off", name = &info.name),
            AgentAccess::Stats => culprit_model::t!("cli.set.agent_stats", name = &info.name),
            AgentAccess::Query => culprit_model::t!("cli.set.agent_query", name = &info.name),
        });
    }
    out.connection_updated(&info, &messages.join("\n"));
    Ok(0)
}

pub fn audit(ws: &Workspace, args: AuditArgs, out: &Out) -> Result<u8> {
    let entries = ws.audit_log(args.limit)?;
    if out.format() == Format::Json {
        out.value(&json!(entries));
        return Ok(0);
    }
    if entries.is_empty() {
        out.line(format_args!("{} {}", culprit_model::t!("cli.audit.none"), culprit_model::t!("cli.audit.how")));
        return Ok(0);
    }
    for e in entries {
        let outcome = match e.outcome {
            AuditOutcome::Ok => culprit_model::t!("cli.audit.ok"),
            AuditOutcome::Error => culprit_model::t!("cli.audit.error"),
            AuditOutcome::Denied => culprit_model::t!("cli.audit.denied"),
        };
        let sql = e.sql.as_deref().map(|s| s.split_whitespace().collect::<Vec<_>>().join(" ")).unwrap_or_default();
        let detail = if sql.is_empty() { e.message.unwrap_or_default() } else { sql };
        out.line(format_args!(
            "{}  {:<14} {:<16} {:<18} {:<6} {:>7}  {}",
            e.ts.get(..19).unwrap_or(&e.ts).replace('T', " "),
            e.client.chars().take(14).collect::<String>(),
            e.tool,
            e.connection.unwrap_or_default(),
            outcome,
            culprit_model::format::duration(e.duration_ms),
            detail.chars().take(100).collect::<String>()
        ));
        for index in e.with_indexes.iter().flatten() {
            out.line(format_args!("    {}", index.split_whitespace().collect::<Vec<_>>().join(" ")));
        }
    }
    Ok(0)
}

pub async fn agent(ws: &Workspace, command: AgentCommand, out: &Out) -> Result<u8> {
    match command {
        AgentCommand::Init(args) => {
            check_saved_names(ws, &args.connections)?;
            let dir = args
                .dir
                .canonicalize()
                .map_err(|e| Error::file(culprit_model::error::ErrorCode::NotFound, &args.dir, &e))?;
            let report =
                culprit_mcp::init(&culprit_mcp::InitOptions { dir, connections: args.connections, mcp: !args.no_mcp })?;
            if out.format() == Format::Json {
                out.value(&json!(report));
                return Ok(0);
            }
            for f in &report.files {
                out.line(format_args!("{:<9} {}", f.action, f.path));
            }
            if !args.no_mcp {
                out.line(format_args!(
                    "\n{} {}",
                    culprit_model::t!("cli.agent.claude_code"),
                    culprit_model::t!("cli.agent.others")
                ));
            }
            Ok(0)
        }
        AgentCommand::TriageWarehouse(args) => triage_cmd::run(ws, args, out).await,
    }
}
