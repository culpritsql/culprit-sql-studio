//! `culprit plan`: read plans saved by other tools and compare any two plans.

use std::io::Read;
use std::path::Path;

use std::path::PathBuf;

use clap::Subcommand;
use culprit_core::{Error, Plan, Result};
use culprit_plans as plans;
use culprit_plans::admission::{BUILTIN_PLAN_FORMATS, PlanRoster};
use culprit_workspace::Workspace;
use culprit_workspace::export::{ExportFormat, ExportOptions};

use crate::output::Out;

#[derive(Subcommand)]
pub enum PlanCommand {
    /// Read a plan and print it as a tree: a .sqlplan, EXPLAIN (FORMAT JSON) or text output, MySQL JSON or tree output.
    Show {
        /// A file, `-` for stdin, or `<connection>:<query_id>[:<plan_id>]` for a plan of a query in the latest report.
        source: String,
    },
    /// Compare two plans: which operators changed, where the cost moved, which estimates shifted. B is compared to A.
    Diff {
        /// The baseline: a file, `-`, or `<connection>:<query_id>[:<plan_id>]`.
        a: String,
        /// The plan to compare: a file, `-`, or `<connection>:<query_id>[:<plan_id>]`.
        b: String,
    },
    /// Share a plan, or the comparison of two, as Markdown (default), a self-contained HTML page (--html) or the plan's
    /// own text (--native: .sqlplan, EXPLAIN JSON or text). Literal values are redacted unless --no-redact.
    Export {
        /// A file, `-`, or `<connection>:<query_id>[:<plan_id>]`.
        a: String,
        /// A second plan to compare A with.
        b: Option<String>,
        #[arg(long, conflicts_with = "native")]
        html: bool,
        #[arg(long)]
        native: bool,
        #[arg(long)]
        no_redact: bool,
        /// Write to this file instead of standard output.
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
    },
}

pub async fn run(ws: &Workspace, command: PlanCommand, out: &Out) -> Result<u8> {
    let plan_roster = PlanRoster::new(ws.roster(), BUILTIN_PLAN_FORMATS);
    match command {
        PlanCommand::Show { source } => {
            let (plan, _) = load(ws, &plan_roster, &source).await?;
            out.plan_in(ws.plan_view(&plan)?);
        }
        PlanCommand::Diff { a, b } => {
            if a == "-" && b == "-" {
                return Err(Error::invalid(culprit_core::t!("cli.plan_cmd.one_stdin")));
            }
            let (plan_a, name_a) = load(ws, &plan_roster, &a).await?;
            let (plan_b, name_b) = load(ws, &plan_roster, &b).await?;
            let (name_a, name_b) = if name_a == name_b { sides() } else { (name_a, name_b) };
            let a_view = ws.plan_view(&plan_a)?;
            let b_view = ws.plan_view(&plan_b)?;
            let diff = ws.diff_plans_in(a_view, &name_a, b_view, &name_b, connection_of(&a).or(connection_of(&b)))?;
            out.plan_diff(&diff, &name_a, &name_b);
        }
        PlanCommand::Export { a, b, html, native, no_redact, out: path } => {
            let options = ExportOptions { redact: !no_redact, notes: Vec::new() };
            let format = if html {
                ExportFormat::Html
            } else if native {
                ExportFormat::Native
            } else {
                ExportFormat::Markdown
            };
            let (plan_a, name_a) = load(ws, &plan_roster, &a).await?;
            let file = match b {
                Some(b) => {
                    if format == ExportFormat::Native {
                        return Err(Error::invalid(culprit_core::t!("cli.plan_cmd.native_one")));
                    }
                    let (plan_b, name_b) = load(ws, &plan_roster, &b).await?;
                    let (name_a, name_b) = if name_a == name_b { sides() } else { (name_a, name_b) };
                    let a_view = ws.plan_view(&plan_a)?;
                    let b_view = ws.plan_view(&plan_b)?;
                    let diff =
                        ws.diff_plans_in(a_view, &name_a, b_view, &name_b, connection_of(&a).or(connection_of(&b)))?;
                    ws.export_diff_in((a_view, &name_a), (b_view, &name_b), &diff, format, &options)?
                }
                None => ws.export_plan_in(ws.plan_view(&plan_a)?, &name_a, format, &options)?,
            };
            return crate::share_cmd::write_file(&file, path.as_ref());
        }
    }
    Ok(0)
}

/// "plan A" and "plan B": two plans that would read alike by their own names.
fn sides() -> (String, String) {
    (culprit_core::t!("cli.plan_cmd.plan_a"), culprit_core::t!("cli.plan_cmd.plan_b"))
}

/// The connection named by a `<connection>:<query_id>` source, for statistics that explain plan differences.
fn connection_of(source: &str) -> Option<&str> {
    if source == "-" || std::path::Path::new(source).is_file() {
        return None;
    }
    source.split(':').next().filter(|c| !c.is_empty())
}

/// A plan and a short name for it in sentences ("Plan 815", "before.sqlplan").
async fn load(ws: &Workspace, plan_roster: &PlanRoster<'_>, source: &str) -> Result<(Plan, String)> {
    if source == "-" {
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes).map_err(|e| Error::invalid(e.to_string()))?;
        return Ok((plans::decode(&bytes)?.parse_in(plan_roster)?, culprit_core::t!("cli.plan_cmd.stdin")));
    }
    let path = Path::new(source);
    if path.is_file() {
        let bytes = std::fs::read(path).map_err(|e| Error::invalid(format!("{source}: {e}")))?;
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| source.into());
        return Ok((plans::decode(&bytes)?.parse_in(plan_roster)?, name));
    }
    let parts: Vec<&str> = source.split(':').collect();
    let (connection, query_id, plan_id) = match parts.as_slice() {
        [c, q] if !c.is_empty() && !q.is_empty() => (*c, *q, None),
        [c, q, p] if !c.is_empty() && !q.is_empty() && !p.is_empty() => (*c, *q, Some(*p)),
        _ => {
            return Err(Error::not_found(culprit_core::t!("cli.plan_cmd.no_file", source = source))
                .with_hint(culprit_core::t!("cli.plan_cmd.no_file_hint")));
        }
    };
    let plan = ws.query_plan(connection, query_id, plan_id).await?;
    let name = match plan_id {
        Some(id) => culprit_core::t!("cli.plan_cmd.plan_name", id = id),
        None => culprit_core::t!("cli.plan_cmd.query_name", id = query_id),
    };
    Ok((plan, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{ErrorCode, Roster};
    use std::sync::Arc;

    #[tokio::test]
    async fn malformed_decoded_file_omits_the_shifted_position() {
        let dir = std::env::temp_dir().join(format!("culprit-plan-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("plan.json");
        let json = r#"{"x": "encoding='utf-16'",}"#;
        let bytes: Vec<u8> = [0xff, 0xfe].into_iter().chain(json.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        std::fs::write(&file, bytes).unwrap();

        let ws = Workspace::open_in(&dir, Arc::new(culprit_core::builtin_roster()));
        let result = load(&ws, &PlanRoster::new(ws.roster(), BUILTIN_PLAN_FORMATS), file.to_str().unwrap()).await;
        std::fs::remove_dir_all(&dir).unwrap();

        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, "The plan is not valid JSON (invalid syntax)");
    }

    #[tokio::test]
    async fn decoded_file_checks_its_owner_and_parser_before_the_codec() {
        const UNREADABLE: &str = r#"{"Plan":null}"#;
        const VALID: &str = r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#;
        let dir = std::env::temp_dir().join(format!("culprit-plan-file-admission-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("plan.json");
        let name = file.to_str().unwrap();
        let full = Workspace::open_in(&dir, Arc::new(culprit_core::builtin_roster()));
        let excluded = Workspace::open_in(&dir, Arc::new(Roster::new([]).unwrap()));

        for document in [UNREADABLE, VALID] {
            std::fs::write(&file, document).unwrap();
            let roster = PlanRoster::new(excluded.roster(), BUILTIN_PLAN_FORMATS);
            let error = load(&excluded, &roster, name).await.unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidInput);
            assert_eq!(error.message, "Can't tell which database engine this is");
            assert_eq!(error.hint.as_deref(), Some("postgres"));
        }

        std::fs::write(&file, UNREADABLE).unwrap();
        let missing = PlanRoster::new(full.roster(), &[]);
        let no_parser = load(&full, &missing, name).await.unwrap_err();
        assert_eq!(no_parser.code, ErrorCode::Unsupported);
        assert_eq!(no_parser.message, "This JSON isn't a plan Culprit knows");
        assert_eq!(no_parser.hint.as_deref(), Some("postgres"));

        let installed = PlanRoster::new(full.roster(), BUILTIN_PLAN_FORMATS);
        let unreadable = load(&full, &installed, name).await.unwrap_err();
        std::fs::remove_dir_all(&dir).unwrap();
        let raw_error = plans::parse_plan(UNREADABLE).unwrap_err();
        assert_eq!(unreadable.code, raw_error.code);
        assert_eq!(unreadable.message, raw_error.message);
        assert_eq!(unreadable.hint, raw_error.hint);
    }
}
