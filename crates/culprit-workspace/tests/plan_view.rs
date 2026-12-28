use culprit_model::{
    error_detail::CollectionStop,
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::digest,
    workload::StatementOrigin,
};
use culprit_mssql::plan_cache::{retained::RetainedPlanProvenance, runtime::CachedStatementContext};
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
use culprit_protocol::{NativeReadContext, RetainedActualPlanRequest, SourcePartition};
#[path = "support/plan_view_cases.rs"]
pub(super) mod inputs;
#[path = "plan_view/owner_admission.rs"]
mod owner_admission;

fn mark_fixture_plans(snapshot: &mut culprit_core::SnapshotDraft) {
    let projected =
        culprit_core::analysis::plan_catalog::mark_snapshot_in(crate::fixture_admission::admit_snapshot(snapshot))
            .unwrap();
    let workload = snapshot.workload.as_mut().unwrap();
    assert_eq!(workload.queries.len(), projected.len());
    for (row, plan) in workload.queries.iter_mut().zip(projected) {
        row.plan = plan;
    }
}

#[test]
fn landing_two_pin_current_view_uses_qualified_measurements_original_view_does_not() {
    let mut case = inputs::cases().into_iter().find(|case| case.name == "slow-variant").unwrap();
    let query = case.query.as_mut().unwrap();
    let current = crate::plan_view::inputs::plan_view(&case.plan, Some(query));
    let original = crate::plan_view::inputs::plan_view(&case.plan, None);
    assert_eq!(current.query.unwrap().plan_id.as_deref(), Some("slow"));
    assert!(original.query.is_none());
    assert_eq!(
        current.cost_note.as_deref(),
        Some(
            "Its runs read 322 pages a run; the plan's estimated cost is too small to say where that reading happens, so no share of it is put on one step."
        )
    );
    let without_metrics = "The plan as a whole is cheap, so no share of its cost is put on one step.";
    assert_eq!(original.cost_note.as_deref(), Some(without_metrics));
    query.plan_id = Some("unmatched".into());
    assert_eq!(
        crate::plan_view::inputs::cheap_plan_runs(&case.plan, Some(query)),
        culprit_plans::insights::CheapPlanRuns::Unmeasured,
    );
    assert_eq!(
        crate::plan_view::inputs::plan_view(&case.plan, Some(query)).cost_note.as_deref(),
        Some(without_metrics)
    );
}

#[test]
fn landing_two_pin_stopped_catalog_requires_known_and_unambiguous_names() {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
    let mut case = inputs::cases().into_iter().find(|case| case.name == "small-scan").unwrap();
    let mut query = case.query.take().unwrap();
    query.last_seen = Some("2026-11-20T00:00:00Z".into());
    let workload = snapshot.workload.as_mut().unwrap();
    workload.window_end = Some("2026-11-21T00:00:00Z".into());
    workload.queries = vec![query];
    let mut first = snapshot.tables[0].clone();
    first.schema = "shop".into();
    first.name = "widgets".into();
    let mut second = first.clone();
    second.schema = "archive".into();
    snapshot.tables = vec![first, second];
    let inspect = |snapshot: &mut Snapshot, mut plan: Plan, schema: Option<&str>, table: &str| {
        plan.edit_portable(|plan_fields| {
            plan_fields.root.object = Some(schema.map_or_else(|| table.into(), |schema| format!("{schema}.{table}")));
            plan_fields.root.names.relation = Some(culprit_model::PlanRelationName {
                catalog: None,
                schema: schema.map(culprit_model::SqlIdent::new).transpose()?,
                relation: culprit_model::SqlIdent::new(table)?,
            });
            Ok(())
        })
        .unwrap();
        snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
        mark_fixture_plans(snapshot);
        let facts = snapshot.queries()[0].plan.as_ref().unwrap().root.facts();
        (facts.table_indexes.clone(), facts.table_missing.clone())
    };
    assert_eq!(inspect(&mut snapshot, case.plan.clone(), None, "widgets"), (None, None));
    assert_eq!(inspect(&mut snapshot, case.plan.clone(), Some("shop"), "widgets"), (Some(Vec::new()), None));
    assert_eq!(inspect(&mut snapshot, case.plan.clone(), Some("shop"), "removed"), (None, Some("shop.removed".into())),);
    snapshot.workload.as_mut().unwrap().queries[0].last_seen = None;
    assert_eq!(inspect(&mut snapshot, case.plan.clone(), Some("shop"), "removed"), (None, None));
    snapshot.workload.as_mut().unwrap().queries[0].last_seen = Some("2026-11-20T00:00:00Z".into());
    snapshot.indexes.clear();
    assert_eq!(inspect(&mut snapshot, case.plan, Some("shop"), "removed"), (None, None));
}

use async_trait::async_trait;
use culprit_core::{LiveState, SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::{
    ServerInfo,
    error::{Error, Result},
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::engine_ids;
use culprit_workspace::{Provider, ProviderReads};

#[derive(Clone)]
struct PlanReader {
    plan: Plan,
    provenance: RetainedPlanProvenance,
    native_plans: std::collections::BTreeMap<String, NativePlanIdentity>,
}

#[async_trait]
impl culprit_workspace::ScanSource for PlanReader {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::MSSQL)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Err(Error::invalid("not needed"))
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        Err(Error::invalid("not needed"))
    }
}

#[async_trait]
impl ProviderReads for PlanReader {
    async fn stored_plan(&self, _: &str, _: &str) -> Result<Option<Plan>> {
        Ok(Some(self.plan.clone()))
    }
    async fn last_actual_plan(&self, request: &RetainedActualPlanRequest) -> Result<RetainedActualPlan> {
        request.validate()?;
        let mut plan = self.plan.clone();
        plan.edit_portable(|plan_fields| {
            plan_fields.kind = culprit_model::plan::PlanKind::Actual;
            Ok(())
        })
        .unwrap();
        assert_eq!(request.query_id, self.provenance.query.as_ref().unwrap().query_id);
        let mut provenance = self.provenance.clone();
        provenance.native_plan = request.plan_id.as_ref().and_then(|id| self.native_plans.get(id)).cloned();
        Ok(RetainedActualPlan { plan, provenance: culprit_core::telemetry::EngineRetainedPlan::Mssql(provenance) })
    }
    async fn query_progress(&self, session: &str, _: bool) -> Result<culprit_core::QueryProgress> {
        let mut progress =
            culprit_core::QueryProgress::unobserved(session, engine_ids::MSSQL, "2026-10-10T00:00:00Z".into());
        progress.running = Some(true);
        progress.plan = Some(self.plan.clone());
        Ok(progress)
    }
}

#[async_trait]
impl culprit_workspace::QuerySession for PlanReader {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Ok(self.plan.clone())
    }
    async fn live(&self) -> Result<LiveState> {
        Err(Error::invalid("not needed"))
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(Error::invalid("not needed"))
    }
}

impl Provider for PlanReader {}

fn known_retained_fixture() -> (inputs::Case, PlanReader, culprit_model::identity::DatabaseIdentity) {
    let mut case = inputs::cases().into_iter().find(|case| case.name == "slow-variant").unwrap();
    let query = case.query.as_mut().unwrap();
    let native_query = NativeQueryIdentity {
        query_id: "7001".into(),
        qualifiers: [
            ("context_settings_id".into(), "5".into()),
            ("object_id".into(), "0".into()),
            ("query_hash".into(), "0123456789ABCDEF".into()),
            ("initial_compile_at".into(), "2026-10-09T06:00:00.000000000Z".into()),
        ]
        .into(),
    };
    query.native_identity = Some(native_query.clone());
    let mut native_plans = std::collections::BTreeMap::new();
    for (index, variant) in query.plans.iter_mut().enumerate() {
        let identity = NativePlanIdentity {
            plan_id: (9001 + index).to_string(),
            query: native_query.clone(),
            qualifiers: [
                ("plan_hash".into(), "0011223344556677".into()),
                ("initial_compile_at".into(), "2026-10-09T06:00:00.000000000Z".into()),
            ]
            .into(),
        };
        variant.native_identity = Some(identity.clone());
        native_plans.insert(identity.plan_id.clone(), identity);
    }
    query.native_plan_identity = query
        .plans
        .iter()
        .find(|variant| Some(&variant.id) == query.plan_id.as_ref())
        .and_then(|variant| variant.native_identity.clone());
    let mut target = culprit_model::identity::DatabaseIdentity::server(
        engine_ids::MSSQL,
        "culprit_demo",
        "replay.invalid",
        1433,
        None,
    );
    target.incarnation = Some("owned-test-database-incarnation".into());
    let provenance = RetainedPlanProvenance {
        read: NativeReadContext {
            target: target.clone().into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: engine_ids::MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("owned-test-machine"),
                    native: NativeIdentity::new("owned-test-instance"),
                }),
                epoch: Some("owned-test-process-epoch".into()),
            },
            observed_from: "2026-10-10T00:00:00Z".into(),
            observed_until: "2026-10-10T00:00:01Z".into(),
            database_writable: Some(true),
        },
        statement: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: "0x0102".into(),
                sql_handle: "0x0304".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2026-10-09T06:00:00.003".into(),
                plan_generation: "1".into(),
            },
            database_id: 7,
            query_hash: None,
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: None,
            source_text_complete: false,
        },
        query: Some(native_query),
        native_plan: None,
    };
    let reader = PlanReader { plan: case.plan.clone(), provenance, native_plans };
    (case, reader, target)
}

#[tokio::test]
async fn workspace_plan_endpoints_project_the_selected_variant_and_execution_state() {
    let home = std::env::temp_dir().join(format!("culprit-plan-view-{}", std::process::id()));
    let (mut case, mut reader, target) = known_retained_fixture();
    let query = case.query.take().unwrap();
    let query_id = query.id.clone();
    // Deliberately stale input: all endpoints must replace it with their own context.
    case.plan
        .edit_portable(|plan_fields| {
            plan_fields.view.as_mut().unwrap().cost_note = Some("obsolete".into());
            Ok(())
        })
        .unwrap();
    reader.plan = case.plan.clone();
    let ws = culprit_workspace::Workspace::open_in(
        &home,
        std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap()),
    )
    .with_provider(
        engine_ids::MSSQL,
        culprit_workspace::ProviderRegistration::new(
            engine_ids::MSSQL,
            std::sync::Arc::new(move |_, _context| Ok(Box::new(reader.clone()))),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    ws.connections()
        .add(culprit_workspace::NewConnection {
            name: "replayed".into(),
            input: "mssql://reader@replay.invalid/culprit_demo".into(),
            auth: Some(culprit_model::AuthKind::PASSWORD),
            environment: culprit_model::Environment::Development,
            ..Default::default()
        })
        .unwrap();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.connection = "replayed".into();
    snapshot.identity = Some(target);
    snapshot.workload.as_mut().unwrap().queries = vec![query];
    let roster = ws.roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
    culprit_workspace::reports::save(&ws.reports().directory("replayed").unwrap(), &report).unwrap();
    for id in ["slow", "fast", "unmeasured"] {
        {
            let plan = ws
                .execution()
                .query_plan(
                    "replayed",
                    culprit_workspace::QueryPlanRequest {
                        query_id: &query_id,
                        plan_id: Some(id),
                        report_id: Some(&report.snapshot.id),
                    },
                )
                .await
                .unwrap()
                .into_plan();
            let view = plan.view.as_ref().unwrap();
            if id == "unmeasured" {
                assert!(view.query.is_none());
                assert!(plan.insights.as_ref().unwrap().note.as_deref().unwrap().contains("No matching measurements"));
            } else {
                assert_eq!(view.query.as_ref().unwrap().plan_id.as_deref(), Some(id));
                let note = view.cost_note.as_deref().unwrap_or_default();
                assert_eq!(note.contains("322 pages a run"), id == "slow", "{id}: {note}");
                assert_ne!(note, "obsolete");
            }
        }
        if id == "unmeasured" {
            let error = ws
                .execution()
                .last_actual_plan(
                    "replayed",
                    culprit_workspace::QueryPlanRequest {
                        query_id: &query_id,
                        plan_id: Some(id),
                        report_id: Some(&report.snapshot.id),
                    },
                )
                .await
                .unwrap_err();
            assert!(matches!(error.detail, Some(culprit_model::error::ErrorDetail::ActualPlanIdentityUnverified)));
            continue;
        }
        let retained = ws
            .execution()
            .last_actual_plan(
                "replayed",
                culprit_workspace::QueryPlanRequest {
                    query_id: &query_id,
                    plan_id: Some(id),
                    report_id: Some(&report.snapshot.id),
                },
            )
            .await
            .unwrap()
            .into_plan();
        assert!(retained.view.as_ref().unwrap().query.is_none());
        assert!(serde_json::to_value(retained.facts()).unwrap().get("retained").is_none());
        assert!(retained.insights.as_ref().unwrap().items.iter().all(|item| item.fix_sql.is_none()));
        let note = retained.view.as_ref().unwrap().cost_note.as_deref().unwrap_or_default();
        assert!(!note.contains("322 pages a run") && !note.contains("20 ms"));
    }
    let explained = ws
        .execution()
        .explain(&ws.connections().select("replayed").unwrap(), "SELECT 1", ExplainMode::Estimated)
        .await
        .unwrap();
    assert!(explained.view.is_some());
    assert!(explained.view.as_ref().unwrap().query.is_none());
    let progress = ws
        .execution()
        .query_progress(&ws.connections().select("replayed").unwrap(), "52", true)
        .await
        .unwrap()
        .plan
        .unwrap();
    let view = progress.view.as_ref().unwrap();
    assert_eq!(view.kind, culprit_model::plan::PlanKind::Estimated);
    assert!(view.actual.is_none());
    std::fs::remove_dir_all(home).unwrap();
}

fn retained_workspace(
    queries: Vec<culprit_core::QueryStat>,
    target: Option<culprit_model::identity::DatabaseIdentity>,
    reader: Option<PlanReader>,
) -> (tempfile::TempDir, culprit_workspace::Workspace, culprit_core::Report) {
    let directory = tempfile::tempdir().unwrap();
    let workspace = culprit_workspace::Workspace::open_in(
        directory.path(),
        std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap()),
    )
    .with_provider(
        engine_ids::MSSQL,
        culprit_workspace::ProviderRegistration::new(
            engine_ids::MSSQL,
            std::sync::Arc::new(move |_, _context| match &reader {
                Some(reader) => Ok(Box::new(reader.clone())),
                None => panic!("unverified retained-plan identity must fail before provider creation"),
            }),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    workspace
        .connections()
        .add(culprit_workspace::NewConnection {
            name: "replayed".into(),
            input: "mssql://reader@replay.invalid/culprit_demo".into(),
            auth: Some(culprit_model::AuthKind::PASSWORD),
            environment: culprit_model::Environment::Development,
            ..Default::default()
        })
        .unwrap();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.connection = "replayed".into();
    snapshot.identity = target;
    snapshot.workload.as_mut().unwrap().queries = queries;
    let roster = workspace.roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
    culprit_workspace::reports::save(&workspace.reports().directory("replayed").unwrap(), &report).unwrap();
    (directory, workspace, report)
}

#[tokio::test]
async fn landing_three_pin_retained_envelope_controls_the_workspace_view() {
    let (case, mut reader, target) = known_retained_fixture();
    let query = case.query.unwrap();
    let query_id = query.id.clone();
    reader
        .plan
        .edit_portable(|plan_fields| {
            plan_fields.root.act_rows = Some(7.0);
            plan_fields.root.act_executions = Some(1.0);
            Ok(())
        })
        .unwrap();
    let (_directory, workspace, report) =
        retained_workspace(vec![query.clone()], Some(target.clone()), Some(reader.clone()));
    let plan = workspace
        .execution()
        .last_actual_plan(
            "replayed",
            culprit_workspace::QueryPlanRequest {
                query_id: &query_id,
                plan_id: Some("slow"),
                report_id: Some(&report.snapshot.id),
            },
        )
        .await
        .unwrap()
        .into_plan();
    let view = plan.view.as_ref().unwrap();
    assert_eq!(view.nodes[0].rows_out, Some(7.0));
    assert!(view.query.is_none());
    assert_eq!(
        plan.insights.as_ref().unwrap().note.as_deref(),
        Some(
            "This retained execution has measured rows. Its execution group and relationship to the selected workload period are unverified."
        )
    );

    // The operator facts and selected IDs are identical. Only the envelope's database incarnation changed.
    let mut different = target.clone();
    different.incarnation = Some("different-native-incarnation".into());
    reader.provenance.read.target = different.into();
    let (_directory, workspace, report) = retained_workspace(vec![query], Some(target), Some(reader));
    let error = workspace
        .execution()
        .last_actual_plan(
            "replayed",
            culprit_workspace::QueryPlanRequest {
                query_id: &query_id,
                plan_id: Some("slow"),
                report_id: Some(&report.snapshot.id),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        serde_json::to_value(error).unwrap(),
        serde_json::to_value(CollectionStop::SourceChanged.error()).unwrap()
    );
}

#[tokio::test]
async fn landing_three_pin_redacted_retained_plan_bytes() {
    let (case, mut reader, target) = known_retained_fixture();
    let query = case.query.unwrap();
    let query_id = query.id.clone();
    reader
        .plan
        .edit_portable(|plan_fields| {
            plan_fields.statement = Some("SELECT id FROM shop.widgets WHERE name = N'private-plan-marker'".into());
            plan_fields.root.act_rows = Some(7.0);
            plan_fields.root.act_executions = Some(1.0);
            Ok(())
        })
        .unwrap();
    let (_directory, workspace, report) = retained_workspace(vec![query], Some(target), Some(reader));
    let plan = workspace
        .execution()
        .last_actual_plan(
            "replayed",
            culprit_workspace::QueryPlanRequest {
                query_id: &query_id,
                plan_id: Some("slow"),
                report_id: Some(&report.snapshot.id),
            },
        )
        .await
        .unwrap()
        .into_plan();
    let shared =
        culprit_core::analysis::plan_presentation::redact_plan_in(crate::fixture_admission::admit_plan(&plan)).unwrap();
    let bytes = serde_json::to_vec(&shared).unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    for withheld in ["private-plan-marker", "owned-test-machine", "replay.invalid", "\"retained\""] {
        assert!(!text.contains(withheld), "{withheld} escaped redaction");
    }
    assert_eq!(shared.plan_version(), culprit_model::plan::PLAN_WIRE_VERSION);
    assert_eq!(shared.statement.as_deref(), Some("SELECT id FROM shop.widgets WHERE name = '?'"));
    assert_eq!(shared.root.act_rows, Some(7.0));
    assert_eq!(shared.root.act_executions, Some(1.0));
    assert!(shared.facts.constants_redacted);
    assert_eq!(digest(&bytes), "8e24765b541faacd10ad9403e8eb4be70cd9cccfc33fec3b288950ca49a45ed9");
}

#[test]
fn standalone_plan_rejects_the_removed_retained_field() {
    let (_, reader, _) = known_retained_fixture();
    assert!(reader.provenance.is_valid());
    let mut document = serde_json::to_value(reader.plan).unwrap();
    assert!(document.get("format").is_none());
    let current = crate::fixture_admission::parse_plan_fixture(&document.to_string()).unwrap();
    assert_eq!(current.plan_version(), culprit_model::plan::PLAN_WIRE_VERSION);

    document["facts"]["retained"] = serde_json::to_value(reader.provenance).unwrap();
    let error = crate::fixture_admission::parse_plan_fixture(&document.to_string()).unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
    assert!(error.message.contains("the saved plan does not match the expected shape"), "{error}");
}

#[tokio::test]
async fn ambiguous_retained_query_identity_refuses_exact_and_latest_reads_before_provider_creation() {
    let (mut case, _, target) = known_retained_fixture();
    let query = case.query.take().unwrap();
    let id = query.id.clone();
    let mut peer = query.clone();
    peer.native_identity = None;
    peer.native_plan_identity = None;
    peer.plan = None;
    peer.plans.clear();
    peer.plan_id = None;
    let mut queries = vec![query, peer];
    for _ in 0..2 {
        let (_directory, workspace, report) = retained_workspace(queries.clone(), Some(target.clone()), None);
        for report_id in [Some(report.snapshot.id.as_str()), None] {
            for query_id in [id.as_str(), "  "] {
                let request = culprit_workspace::QueryPlanRequest { query_id, plan_id: Some("slow"), report_id };
                let error = workspace.execution().last_actual_plan("replayed", request).await.unwrap_err();
                assert_eq!(error.code, culprit_model::error::ErrorCode::NotFound);
            }
        }
        queries.reverse();
    }
}

#[tokio::test]
async fn missing_report_query_plan_or_target_identity_refuses_retained_reads_before_provider_creation() {
    enum MissingIdentity {
        Query,
        Plan,
        Target,
    }
    for missing in [MissingIdentity::Query, MissingIdentity::Plan, MissingIdentity::Target] {
        let (mut case, _, target) = known_retained_fixture();
        let mut query = case.query.take().unwrap();
        let mut target = Some(target);
        match missing {
            MissingIdentity::Query => query.native_identity = None,
            MissingIdentity::Plan => {
                query.native_plan_identity = None;
                query.plans.iter_mut().find(|variant| variant.id == "slow").unwrap().native_identity = None;
            }
            MissingIdentity::Target => target = None,
        }
        let query_id = query.id.clone();
        let (_directory, workspace, report) = retained_workspace(vec![query], target, None);
        let error = workspace
            .execution()
            .last_actual_plan(
                "replayed",
                culprit_workspace::QueryPlanRequest {
                    query_id: &query_id,
                    plan_id: Some("slow"),
                    report_id: Some(&report.snapshot.id),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(error.detail, Some(culprit_model::error::ErrorDetail::ActualPlanIdentityUnverified)));
    }
}

#[tokio::test]
async fn an_engine_without_retained_plans_keeps_its_capability_refusal_without_requiring_native_lookup_proof() {
    let directory = tempfile::tempdir().unwrap();
    let workspace = culprit_workspace::Workspace::open_in(
        directory.path(),
        std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap()),
    )
    .with_provider(
        engine_ids::POSTGRES,
        culprit_workspace::ProviderRegistration::new(
            engine_ids::POSTGRES,
            std::sync::Arc::new(|_, _context| panic!("a refused capability cannot create a native provider")),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    workspace
        .connections()
        .add(culprit_workspace::NewConnection {
            name: "replayed".into(),
            input: "postgres://reader@replay.invalid/sample".into(),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
    snapshot.connection = "replayed".into();
    let query_id = snapshot.queries()[0].id.clone();
    assert!(snapshot.queries()[0].native_identity.is_none());
    let roster = workspace.roster();
    let owner = roster.require(&engine_ids::POSTGRES).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
    culprit_workspace::reports::save(&workspace.reports().directory("replayed").unwrap(), &report).unwrap();
    let error = workspace
        .execution()
        .last_actual_plan(
            "replayed",
            culprit_workspace::QueryPlanRequest {
                query_id: &query_id,
                plan_id: None,
                report_id: Some(&report.snapshot.id),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::Unsupported);
    assert!(error.detail.is_none(), "the normal unsupported capability still permits the UI's measured-run path");
    assert_eq!(
        error.message,
        culprit_model::engine_access::EngineAccess::admitted(owner)
            .refused(culprit_model::Ability::LastActualPlan)
            .message
    );
}

#[tokio::test]
async fn reused_native_query_plan_ids_or_a_different_current_database_do_not_authorize_retained_output() {
    enum ChangedIdentity {
        QueryContext,
        PlanGeneration,
        Target,
    }
    for changed in [ChangedIdentity::QueryContext, ChangedIdentity::PlanGeneration, ChangedIdentity::Target] {
        let (mut case, mut reader, target) = known_retained_fixture();
        match changed {
            ChangedIdentity::QueryContext => {
                let query = reader.provenance.query.as_mut().unwrap();
                query.qualifiers.insert("context_settings_id".into(), "6".into());
                for plan in reader.native_plans.values_mut() {
                    plan.query = query.clone();
                }
            }
            ChangedIdentity::PlanGeneration => {
                for plan in reader.native_plans.values_mut() {
                    plan.qualifiers.insert("initial_compile_at".into(), "2026-10-09T07:00:00.000000000Z".into());
                }
            }
            ChangedIdentity::Target => {
                let mut different = target.clone();
                different.incarnation = Some("different-current-database-incarnation".into());
                reader.provenance.read.target = different.into();
            }
        }
        let query = case.query.take().unwrap();
        let query_id = query.id.clone();
        let (_directory, workspace, report) = retained_workspace(vec![query], Some(target), Some(reader));
        let error = workspace
            .execution()
            .last_actual_plan(
                "replayed",
                culprit_workspace::QueryPlanRequest {
                    query_id: &query_id,
                    plan_id: Some("slow"),
                    report_id: Some(&report.snapshot.id),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    }
}

#[test]
fn measured_variant_context_and_outliers_survive_the_shared_projection() {
    let cases = inputs::cases();
    let view = |name: &str| cases.iter().find(|c| c.name == name).unwrap().plan.view.as_ref().unwrap();
    assert!(view("wide-read").cost_note.as_ref().unwrap().contains("72 pages a run"));
    assert!(view("slow-variant").cost_note.as_ref().unwrap().contains("322 pages a run"));
    let fast = view("fast-variant").cost_note.as_ref().unwrap();
    assert!(!fast.contains("322 pages") && !fast.contains("20 ms"));
    assert!(view("slow-duration").cost_note.as_ref().unwrap().contains("averaged 20 ms"));
    let outlier = view("outlier").cost_note.as_ref().unwrap();
    assert!(outlier.contains("4 runs took 2.4 s in all, with the slowest taking 2.4 s"));
    let small = &view("small-scan").nodes[0];
    assert!(small.no_share_reason.as_ref().unwrap().contains("as a whole is cheap"));
    assert!(small.finding_no_share_reason.as_ref().unwrap().contains("all 3.9K rows of shop.widgets"));
}

#[test]
fn actual_facts_share_one_clock_and_keep_missing_values_unknown() {
    let cases = inputs::cases();
    let view = |name: &str| cases.iter().find(|c| c.name == name).unwrap().plan.view.as_ref().unwrap();
    let triggers = view("triggers").actual.as_ref().unwrap();
    assert_eq!(
        (triggers.elapsed_ms, triggers.memory_granted_kb, triggers.memory_used_kb),
        (Some(10.0), Some(1024.0), None)
    );
    assert_eq!((triggers.triggers.len(), triggers.triggers[0].time_ms), (1, 120.5));
    let rows = view("rows-only");
    assert_eq!(rows.timed_total_ms, None);
    let actual = rows.actual.as_ref().unwrap();
    assert!(!actual.timed);
    assert_eq!((actual.elapsed_ms, actual.cpu_ms), (None, None));
    assert!(rows.states_shares, "unknown zero time must not claim a costed plan was measured cheap");
    let batch = view("batch-mode");
    assert_eq!(batch.timed_total_ms, Some(47.0));
    assert_eq!(batch.nodes.iter().find(|n| n.id == 2).unwrap().own_ms, Some(15.0));
    let compute = batch.nodes.iter().find(|n| n.id == 1).unwrap();
    assert_eq!((compute.own_ms, compute.time_share), (None, None));
    assert!(batch.time_note.as_ref().unwrap().contains("untimed"));
    let worst = view("estimate-origin").actual.as_ref().unwrap();
    assert_eq!((worst.worst_estimate_node, worst.worst_estimate), (Some(1), Some(5000.0)));
}

#[test]
fn partial_execution_is_not_projected_as_a_completed_actual_run() {
    let cases = inputs::cases();
    let progress = cases.iter().find(|c| c.name == "in-progress").unwrap();
    assert_eq!(progress.plan.kind, culprit_model::plan::PlanKind::Actual, "the collected plan stays intact");
    let view = progress.plan.view.as_ref().unwrap();
    assert_eq!(view.kind, culprit_model::plan::PlanKind::Estimated);
    assert!(view.actual.is_none());
    assert!(view.timed_total_ms.is_none());
}

#[test]
fn imported_plan_json_cannot_supply_a_stale_or_forged_projection() {
    let mut case = inputs::cases().remove(0);
    case.plan
        .edit_portable(|plan_fields| {
            plan_fields.view.as_mut().unwrap().cost_note = Some("A stale explanation".into());
            plan_fields.view.as_mut().unwrap().nodes[0].cost_share = Some(999.0);
            Ok(())
        })
        .unwrap();
    let text = serde_json::to_string(&case.plan).unwrap();
    let parsed = crate::fixture_admission::parse_plan_fixture(&text).unwrap();
    let view = parsed.view.as_ref().unwrap();
    assert_ne!(view.cost_note.as_deref(), Some("A stale explanation"));
    assert_ne!(view.nodes[0].cost_share, Some(999.0));

    // Cached projections can change shape between analyzer versions. Only raw plan facts are input.
    for cached in [serde_json::json!({"old_schema": true}), serde_json::json!("obsolete"), serde_json::Value::Null] {
        let mut value = serde_json::to_value(&case.plan).unwrap();
        value["view"] = cached;
        let parsed = crate::fixture_admission::parse_plan_fixture(&value.to_string()).unwrap();
        assert!(parsed.view.is_some(), "the current projection must be recomputed");
        assert_eq!(parsed.root.id, case.plan.root.id);
    }
}

#[test]
fn projected_runs_keep_zero_and_parallel_execution_semantics() {
    let mut plan = inputs::cases().remove(0).plan;
    plan.edit_portable(|plan_fields| {
        plan_fields.root.act_executions = Some(0.0);
        Ok(())
    })
    .unwrap();
    let view = crate::plan_view::inputs::plan_view(&plan, None);
    assert_eq!((view.nodes[0].runs, view.nodes[0].estimated_rows_for_runs), (Some(0.0), Some(0.0)));
    plan.edit_portable(|plan_fields| {
        plan_fields.root.act_executions = Some(4.0);
        plan_fields.root.facts_mut().parallel_threads = Some(4);
        Ok(())
    })
    .unwrap();
    let view = crate::plan_view::inputs::plan_view(&plan, None);
    assert_eq!((view.nodes[0].runs, view.nodes[0].estimated_rows_for_runs), (Some(1.0), Some(plan.root.est_rows)));
}

#[test]
fn browser_plan_view_contracts_match_current_rust_analysis() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/plan-view.sample.json");
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    crate::invariants::assert_browser_json(
        &saved,
        &serde_json::to_value(inputs::cases()).unwrap(),
        "refresh plan view samples",
    );

    let actual: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/actual.sample.json")).unwrap();
    for queries in actual["last_actual"].as_object().unwrap().values() {
        for saved in queries.as_object().unwrap().values() {
            let plan: Plan = serde_json::from_value(saved.clone()).unwrap();
            crate::invariants::assert_browser_json(
                &saved["view"],
                &serde_json::to_value(crate::plan_view::inputs::plan_view(&plan, None)).unwrap(),
                "refresh recorded actual plan projections",
            );
        }
    }
    for frames in actual["progress"].as_object().unwrap().values() {
        for frame in frames.as_array().unwrap() {
            assert_eq!(frame["wait_class"], inputs::wait_class(frame), "refresh recorded progress waits");
            crate::invariants::assert_browser_json(
                &frame["nodes"],
                &inputs::assessed_nodes(frame),
                "refresh recorded operator progress",
            );
        }
        for frame in frames.as_array().unwrap().iter().filter(|f| !f["plan"].is_null()) {
            let plan: Plan = serde_json::from_value(frame["plan"].clone()).unwrap();
            let view = culprit_plans::view::present_progress_plan_in(crate::plan_boundary::portable_input(&plan));
            crate::invariants::assert_browser_json(
                &frame["plan"]["view"],
                &serde_json::to_value(&view).unwrap(),
                "refresh recorded progress projections",
            );
        }
    }
}

mod current_type_schema;
mod native_presentation;
mod page_server_io;

fn fixture_plan() -> culprit_portable_roster::BuiltinPlan {
    let snapshot: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.queries().iter().find_map(|query| query.plan.clone()).unwrap()
}
