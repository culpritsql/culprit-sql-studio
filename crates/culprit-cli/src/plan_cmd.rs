//! `culprit plan`: read plans saved by other tools and compare any two plans.

use std::io::Read;
use std::path::Path;

use std::path::PathBuf;

use clap::Subcommand;
use culprit_core::{Error, Plan, Result};
use culprit_plans as plans;
use culprit_workspace::export::{ExportFormat, ExportOptions};
use culprit_workspace::{Workspace, export_diff, export_plan};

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
    match command {
        PlanCommand::Show { source } => {
            let (plan, _) = load(ws, &source).await?;
            out.plan(&plan);
        }
        PlanCommand::Diff { a, b } => {
            if a == "-" && b == "-" {
                return Err(Error::invalid(culprit_core::t!("cli.plan_cmd.one_stdin")));
            }
            let (plan_a, name_a) = load(ws, &a).await?;
            let (plan_b, name_b) = load(ws, &b).await?;
            let (name_a, name_b) = if name_a == name_b { sides() } else { (name_a, name_b) };
            let diff = ws.diff_plans(&plan_a, &name_a, &plan_b, &name_b, connection_of(&a).or(connection_of(&b)));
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
            let (plan_a, name_a) = load(ws, &a).await?;
            let file = match b {
                Some(b) => {
                    if format == ExportFormat::Native {
                        return Err(Error::invalid(culprit_core::t!("cli.plan_cmd.native_one")));
                    }
                    let (plan_b, name_b) = load(ws, &b).await?;
                    let (name_a, name_b) = if name_a == name_b { sides() } else { (name_a, name_b) };
                    let diff =
                        ws.diff_plans(&plan_a, &name_a, &plan_b, &name_b, connection_of(&a).or(connection_of(&b)));
                    export_diff(&plan_a, &plan_b, &diff, &name_a, &name_b, format, &options)?
                }
                None => export_plan(&plan_a, &name_a, format, &options)?,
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
async fn load(ws: &Workspace, source: &str) -> Result<(Plan, String)> {
    if source == "-" {
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes).map_err(|e| Error::invalid(e.to_string()))?;
        return Ok((plans::decode(&bytes)?.parse()?, culprit_core::t!("cli.plan_cmd.stdin")));
    }
    let path = Path::new(source);
    if path.is_file() {
        let bytes = std::fs::read(path).map_err(|e| Error::invalid(format!("{source}: {e}")))?;
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| source.into());
        return Ok((plans::decode(&bytes)?.parse()?, name));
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

    #[tokio::test]
    async fn malformed_decoded_file_omits_the_shifted_position() {
        let dir = std::env::temp_dir().join(format!("culprit-plan-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("plan.json");
        let json = r#"{"x": "encoding='utf-16'",}"#;
        let bytes: Vec<u8> = [0xff, 0xfe].into_iter().chain(json.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        std::fs::write(&file, bytes).unwrap();

        let result = load(
            &Workspace::open_in(&dir, std::sync::Arc::new(culprit_core::builtin_roster())),
            file.to_str().unwrap(),
        )
        .await;
        std::fs::remove_dir_all(&dir).unwrap();

        let error = result.unwrap_err();
        assert_eq!(error.code, culprit_core::ErrorCode::InvalidInput);
        assert_eq!(error.message, "The plan is not valid JSON (invalid syntax)");
    }
}
