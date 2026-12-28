//! `culprit plan`: read plans saved by other tools and compare any two plans.

use std::path::Path;

use std::path::PathBuf;

use clap::Subcommand;
use culprit_model::error::{Error, Result};
use culprit_plans as plans;
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::export::{ExportFormat, ExportOptions};
use culprit_workspace::plan_io;
use culprit_workspace::{ComparisonOperand, SelectedPlanComparison, Workspace};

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
    let plan_roster = plan_io::scope(ws.roster());
    match command {
        PlanCommand::Show { source } => {
            let (plan, _) = load(ws, plan_roster, &source, false).await?;
            match &plan {
                LoadedPlan::Prepared(plan) => out.prepared_plan(plan)?,
                _ => out.plan_in(ws.plan_view(plan.plan())?)?,
            }
        }
        PlanCommand::Diff { a, b } => {
            if a == "-" && b == "-" {
                return Err(Error::invalid(culprit_model::t!("cli.plan_cmd.one_stdin")));
            }
            let (plan_a, name_a) = load(ws, plan_roster, &a, true).await?;
            let (plan_b, name_b) = load(ws, plan_roster, &b, true).await?;
            let (name_a, name_b) = if name_a == name_b { sides() } else { (name_a, name_b) };
            let diff = ws.diff_comparison_operands([plan_a.operand(), plan_b.operand()], [&name_a, &name_b])?;
            out.plan_diff(&diff, &name_a, &name_b);
        }
        PlanCommand::Export { a, b, html, native, no_redact, out: path } => {
            let options = if no_redact { ExportOptions::for_local_reader() } else { ExportOptions::default() };
            let format = if html {
                ExportFormat::Html
            } else if native {
                ExportFormat::Native
            } else {
                ExportFormat::Markdown
            };
            let (plan_a, name_a) = load(ws, plan_roster, &a, b.is_some()).await?;
            let file = match b {
                Some(b) => {
                    if format == ExportFormat::Native {
                        return Err(Error::invalid(culprit_model::t!("cli.plan_cmd.native_one")));
                    }
                    let (plan_b, name_b) = load(ws, plan_roster, &b, true).await?;
                    let (name_a, name_b) = if name_a == name_b { sides() } else { (name_a, name_b) };
                    ws.export_comparison_operands(
                        [plan_a.operand(), plan_b.operand()],
                        [&name_a, &name_b],
                        format,
                        &options,
                    )?
                }
                None => ws.export_plan_in(ws.plan_view(plan_a.plan())?, &name_a, format, &options)?,
            };
            return crate::share_cmd::write_file(&file, path.as_ref(), no_redact, out);
        }
    }
    Ok(0)
}

/// "plan A" and "plan B": two plans that would read alike by their own names.
fn sides() -> (String, String) {
    (culprit_model::t!("cli.plan_cmd.plan_a"), culprit_model::t!("cli.plan_cmd.plan_b"))
}

enum LoadedPlan {
    Submitted(Box<Plan>),
    Selected(Box<SelectedPlanComparison>),
    Prepared(Box<culprit_workspace::PreparedPlan>),
}

impl LoadedPlan {
    fn plan(&self) -> &Plan {
        match self {
            Self::Submitted(plan) => plan,
            Self::Selected(selection) => selection.plan(),
            Self::Prepared(plan) => plan.view().wire(),
        }
    }

    fn operand(&self) -> ComparisonOperand<'_> {
        match self {
            Self::Submitted(plan) => ComparisonOperand::Submitted(plan),
            Self::Selected(selection) => ComparisonOperand::Selected(selection),
            Self::Prepared(plan) => ComparisonOperand::Submitted(plan.view().wire()),
        }
    }
}

/// Read a plan and its display name, carrying the acquired report only for comparisons.
async fn load(
    ws: &Workspace,
    plan_roster: plan_io::PlanScope<'_>,
    source: &str,
    comparison: bool,
) -> Result<(LoadedPlan, String)> {
    let submitted = |plan| LoadedPlan::Submitted(Box::new(plan));
    let path = Path::new(source);
    if source == "-" || path.is_file() {
        let bytes = crate::input::bytes_or_stdin(path, plans::MAX_ENCODED_PLAN_BYTES as u64)?;
        let name = if source == "-" {
            culprit_model::t!("cli.plan_cmd.stdin")
        } else {
            path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| source.into())
        };
        return Ok((submitted(plans::decode(&bytes)?.parse_in(plan_roster)?), name));
    }
    let parts: Vec<&str> = source.split(':').collect();
    let (connection, query_id, plan_id) = match parts.as_slice() {
        [c, q] if !c.is_empty() && !q.is_empty() => (*c, *q, None),
        [c, q, p] if !c.is_empty() && !q.is_empty() && !p.is_empty() => (*c, *q, Some(*p)),
        _ => {
            return Err(Error::not_found(culprit_model::t!("cli.plan_cmd.no_file", source = source))
                .with_hint(culprit_model::t!("cli.plan_cmd.no_file_hint")));
        }
    };
    let name = match plan_id {
        Some(id) => culprit_model::t!("cli.plan_cmd.plan_name", id = id),
        None => culprit_model::t!("cli.plan_cmd.query_name", id = query_id),
    };
    if comparison {
        let selected = ws.query_plan_for_comparison(connection, query_id, plan_id).await?;
        return Ok((LoadedPlan::Selected(Box::new(selected)), name));
    }
    let prepared = ws
        .execution()
        .query_plan(connection, culprit_workspace::QueryPlanRequest { query_id, plan_id, report_id: None })
        .await?;
    Ok((LoadedPlan::Prepared(Box::new(prepared)), name))
}

#[cfg(test)]
fn fixture_plan(text: &str) -> Result<Plan> {
    let roster = culprit_portable_roster::builtin_roster();
    plan_io::read(text, &roster).map_err(plans::PlanReadError::into_error)
}

#[cfg(test)]
mod tests {
    use culprit_model::error::Result;
    use culprit_portable_roster::BuiltinPlan as Plan;

    use super::*;
    use culprit_model::error::ErrorCode;
    use std::sync::Arc;

    #[derive(Default)]
    struct ComparisonCalls {
        explained: std::sync::atomic::AtomicUsize,
        stored: std::sync::atomic::AtomicUsize,
    }

    struct ComparisonProvider(Arc<ComparisonCalls>);

    #[async_trait::async_trait]
    impl culprit_workspace::ScanSource for ComparisonProvider {
        fn engine(&self) -> culprit_model::Engine {
            culprit_portable_roster::builtin_roster().require(&(culprit_portable_roster::engine_ids::POSTGRES)).unwrap()
        }
        fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
            culprit_protocol::SourceShutdown::Quiescent
        }
        async fn probe(&self) -> Result<culprit_model::ServerInfo> {
            panic!("comparison must not probe")
        }
        async fn acquire(
            &self,
            _: &str,
            _: &culprit_model::snapshot_options::SnapshotOptions,
        ) -> Result<culprit_core::SnapshotAcquisition> {
            panic!("comparison must not scan")
        }
    }

    #[async_trait::async_trait]
    impl culprit_workspace::ProviderReads for ComparisonProvider {
        async fn stored_plan(&self, query: &str, plan: &str) -> Result<Option<Plan>> {
            if (query, plan) == ("provider-query", "retained-plan") {
                let mut retained = fixture_plan(
                    r#"{"Plan":{"Node Type":"Index Only Scan","Relation Name":"orders","Schema":"public","Total Cost":17,"Heap Fetches":5000,"Actual Rows":10000,"Actual Loops":1}}"#,
                )?;
                retained.facts_mut().recorded_execution = Some(culprit_model::changes::Period {
                    start: "2026-11-22T12:00:00Z".into(),
                    end: "2026-11-22T12:01:00Z".into(),
                });
                return Ok(Some(retained));
            }
            assert_eq!((query, plan), ("provider-query", "provider-plan"));
            self.0.stored.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            fixture_plan(r#"{"Plan":{"Node Type":"Sort","Total Cost":23}}"#).map(Some)
        }
    }

    #[async_trait::async_trait]
    impl culprit_workspace::QuerySession for ComparisonProvider {
        async fn live(&self) -> Result<culprit_core::LiveState> {
            panic!("comparison must not open live view")
        }
        async fn run(&self, _: &str, _: usize) -> Result<culprit_model::interactive::ResultSet> {
            panic!("comparison must not run a statement")
        }
        async fn explain(&self, _: &str, _: culprit_model::interactive::ExplainMode) -> Result<Plan> {
            self.0.explained.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            fixture_plan(r#"{"Plan":{"Node Type":"Index Scan","Relation Name":"orders","Total Cost":17}}"#)
        }
    }

    impl culprit_workspace::Provider for ComparisonProvider {}

    fn comparison_workspace(directory: &Path, calls: Arc<ComparisonCalls>) -> Workspace {
        let ws = Workspace::open_in(directory, Arc::new(culprit_portable_roster::builtin_roster()))
            .with_provider(
                culprit_portable_roster::engine_ids::POSTGRES,
                culprit_workspace::ProviderRegistration::new(
                    culprit_portable_roster::engine_ids::POSTGRES,
                    Arc::new(move |_, _| {
                        Ok(Box::new(ComparisonProvider(calls.clone())) as Box<dyn culprit_workspace::Provider>)
                    }),
                    culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            )
            .unwrap();
        ws.connections()
            .add(culprit_workspace::NewConnection {
                name: "saved".into(),
                input: "postgres://reader@reports.invalid/demo".into(),
                auth: Some(culprit_model::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        ws
    }

    #[tokio::test]
    async fn diff_and_share_fetch_the_same_plans_as_query_plan() {
        use std::sync::atomic::Ordering::Relaxed;

        let directory = std::env::temp_dir().join(format!("culprit-comparison-provider-{}", std::process::id()));
        let calls = Arc::new(ComparisonCalls::default());
        let ws = comparison_workspace(&directory, calls.clone());
        let mut report: culprit_core::Report =
            serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
        report.evidence = None;
        let row = &mut report.snapshot.workload.as_mut().unwrap().queries[0];
        row.plan = Some(
            fixture_plan(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":41}}"#).unwrap(),
        );
        row.plan_id = None;
        row.plans.clear();
        let a = format!("saved:{}", row.id);
        let b = "saved:provider-query:provider-plan";
        culprit_workspace::reports::save(&ws.reports().directory("saved").unwrap(), &report).unwrap();
        let roster = plan_io::scope(ws.roster());
        let (before, _) = load(&ws, roster, &a, true).await.unwrap();
        let (after, _) = load(&ws, roster, b, true).await.unwrap();
        assert_eq!((before.plan().root.op.as_str(), after.plan().root.op.as_str()), ("Index Scan", "Sort"));
        let diff = ws.diff_comparison_operands([before.operand(), after.operand()], ["Before", "After"]).unwrap();
        assert_eq!((diff.cost_a, diff.cost_b), (Some(17.0), Some(23.0)));
        let out = Out::new(crate::output::Format::Json);
        run(&ws, PlanCommand::Diff { a: a.clone(), b: b.into() }, &out).await.unwrap();
        let exported = directory.join("comparison.md");
        run(
            &ws,
            PlanCommand::Export {
                a,
                b: Some(b.into()),
                html: false,
                native: false,
                no_redact: false,
                out: Some(exported.clone()),
            },
            &out,
        )
        .await
        .unwrap();
        let contents = std::fs::read_to_string(exported).unwrap();
        assert!(contents.contains("Index Scan") && contents.contains("Sort") && !contents.contains("Seq Scan"));
        assert_eq!((calls.explained.load(Relaxed), calls.stored.load(Relaxed)), (3, 3));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn show_keeps_the_retained_acquisition_note_without_standalone_fix_sql() {
        let directory = std::env::temp_dir().join(format!("culprit-retained-plan-{}", std::process::id()));
        let ws = comparison_workspace(&directory, Arc::new(ComparisonCalls::default()));
        let roster = plan_io::scope(ws.roster());
        let (loaded, _) = load(&ws, roster, "saved:provider-query:retained-plan", false).await.unwrap();
        let LoadedPlan::Prepared(plan) = loaded else { panic!("retained lookup must carry its preparation") };
        let standalone = culprit_core::analysis::plan_presentation::insight_set_in(plan.view()).unwrap();
        let policy = culprit_model::disclosure::SqlDisclosure::redacted(plan.view().policy());
        assert!(
            standalone.insights().items.iter().any(|i| i
                .fix_sql
                .as_ref()
                .is_some_and(|sql| policy.present_advice(sql).unwrap().starts_with("VACUUM")))
        );
        let (json, text) = Out::new(crate::output::Format::Text).prepared_insight_output(&plan).unwrap();
        let note = json["insights"]["note"].as_str().unwrap();
        assert!(note.contains("2026-11-22T12:00:00Z") && text.contains(note));
        assert!(!text.contains("VACUUM (ANALYZE)"));
        let items = json["insights"]["items"].as_array().unwrap();
        assert!(items.iter().any(|i| i["rule"] == "heap-fetches"));
        assert!(items.iter().all(|i| i["severity"] == "low" && i["fix_sql"].is_null()));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn malformed_decoded_file_omits_the_shifted_position() {
        let dir = std::env::temp_dir().join(format!("culprit-plan-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("plan.json");
        let json = r#"{"x": "encoding='utf-16'",}"#;
        let bytes: Vec<u8> = [0xff, 0xfe].into_iter().chain(json.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        std::fs::write(&file, bytes).unwrap();

        let ws = Workspace::open_in(&dir, Arc::new(culprit_portable_roster::builtin_roster()));
        let result = load(&ws, plan_io::scope(ws.roster()), file.to_str().unwrap(), false).await;
        std::fs::remove_dir_all(&dir).unwrap();

        let error = result.err().unwrap();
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
        let full = Workspace::open_in(&dir, Arc::new(culprit_portable_roster::builtin_roster()));
        let excluded = Workspace::open_in(&dir, Arc::new(culprit_portable_roster::builtin_subset(&[]).unwrap()));

        for document in [UNREADABLE, VALID] {
            std::fs::write(&file, document).unwrap();
            let roster = plan_io::scope(excluded.roster());
            let error = load(&excluded, roster, name, false).await.err().unwrap();
            assert_eq!(error.code, ErrorCode::InvalidInput);
            assert_eq!(error.message, "Can't tell which database engine this is");
            assert_eq!(error.hint.as_deref(), Some("postgres"));
        }

        std::fs::write(&file, UNREADABLE).unwrap();
        let missing = without_native_codecs(full.roster());
        let no_parser = load(&full, missing, name, false).await.err().unwrap();
        assert_eq!(no_parser.code, ErrorCode::Unsupported);
        assert_eq!(no_parser.message, "This JSON isn't a plan Culprit knows");
        assert_eq!(no_parser.hint.as_deref(), Some("postgres"));

        let installed = plan_io::scope(full.roster());
        let unreadable = load(&full, installed, name, false).await.err().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let raw_error = fixture_plan(UNREADABLE).unwrap_err();
        assert_eq!(unreadable.code, raw_error.code);
        assert_eq!(unreadable.message, raw_error.message);
        assert_eq!(unreadable.hint, raw_error.hint);
    }

    /// Keep format recognition available in tests with all native decoders disabled.
    fn without_native_codecs(roster: &culprit_model::Roster) -> plan_io::PlanScope<'_> {
        use culprit_model::plan::{CodecRegistration, PlanRegistration};
        use culprit_plans::PlanScope;
        use culprit_workspace::plan_io::{AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};
        type Registrations = [PlanRegistration<AnyNativePlan, ExtendedEventsBatch>];
        static DISABLED: std::sync::OnceLock<Box<Registrations>> = std::sync::OnceLock::new();
        let registrations = DISABLED.get_or_init(|| {
            PLAN_REGISTRATIONS
                .iter()
                .map(|entry| {
                    let codecs = entry
                        .codecs
                        .iter()
                        .map(|codec| CodecRegistration { codec: None, ..*codec })
                        .collect::<Vec<_>>()
                        .into_boxed_slice();
                    PlanRegistration {
                        id: entry.id,
                        policy: entry.policy,
                        codecs: Box::leak(codecs),
                        deadlocks: &[],
                        events: &[],
                        hooks: None,
                    }
                })
                .collect()
        });
        PlanScope { registrations, admission: Some(roster) }
    }
}
