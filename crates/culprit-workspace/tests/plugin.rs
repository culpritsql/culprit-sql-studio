//! An application embedding the engine can plug in its own checks and its own provider; scans, `checks` and offline analysis
//! all go through them.

use culprit_portable_roster::engine_ids;
use culprit_protocol::RecipePurpose;
use culprit_protocol::provider_observation::ProviderReadKind;
use culprit_protocol::recipes::RecipeSubject;
use culprit_workspace::QuerySession;
use culprit_workspace::ScanSource;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use culprit_core::{Check, Finding, LiveState, SnapshotDraft as Snapshot};
use culprit_model::{
    AuthKind, Capability, EngineId, Environment, ServerInfo,
    error::{Error, ErrorCode, Result},
    finding::{Category, CheckInfo},
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::saved::SaveQuery;
use culprit_workspace::{NewConnection, Provider, ProviderReads, Workspace};

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json")
}

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("culprit-plugin-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn provisioned_workspace(dir: PathBuf, roster: Arc<culprit_model::Roster>) -> Workspace {
    Workspace::create_in(dir, roster, Arc::new(culprit_workspace::secrets::Memory::default())).unwrap()
}

#[test]
fn a_runtime_provider_lists_its_own_recipes_without_a_compiled_provider_or_factory_call() {
    use culprit_core::telemetry::*;
    use culprit_protocol::CollectionBudget;
    let root = tempfile::tempdir().unwrap();
    let declaration = RecipeDescriptor {
        id: "external.focused-page".into(),
        version: 1,
        late_by_seconds: 0,
        purpose: RecipePurpose::Investigation,
        selector: RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWait,
        )),
        subjects: vec![RecipeSubject::Database],
        budget: CollectionBudget::default(),
        admission: RecipeAdmission::Unqualified,
        keeps_seconds: None,
        uses: None,
    };
    let registration = culprit_workspace::ProviderRegistration::new(
        engine_ids::POSTGRES,
        Arc::new(|_, _context| panic!("static declarations must not construct the runtime provider")),
        culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
        vec![declaration.clone()],
    )
    .unwrap();
    let workspace = Workspace::open_in(root.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(engine_ids::POSTGRES, registration)
        .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "external".into(),
            input: "postgres://reader@unreachable.invalid/catalog".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(workspace.connections().telemetry_recipes("external").unwrap(), vec![declaration]);
}

#[cfg(feature = "yugabyte")]
#[tokio::test]
async fn retained_native_plans_open_offline_without_borrowing_current_catalog_or_measurements() {
    let home = temp_home("native-cache");
    let ws = provisioned_workspace(home.clone(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::YUGABYTE,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::YUGABYTE,
                Arc::new(|_, _context| {
                    Err(Error::internal("Opening this saved plan must not resolve a database provider"))
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "native-cache".into(),
            input: "yugabyte://reader@unavailable.invalid:5433/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/yugabyte-demo.json")).unwrap();
    snapshot.connection = "native-cache".into();
    let q = &mut snapshot.workload.as_mut().unwrap().queries[0];
    let mut cached = crate::fixture_admission::parse_native_plan_fixture(
        include_str!("../../engines/yugabyte/provider/tests/data/qpm.json"),
        culprit_portable_roster::engine_ids::YUGABYTE,
    )
    .unwrap();
    cached.facts_mut().constants_redacted = true;
    q.plan_history = Some(culprit_core::PlanHistory {
        source: culprit_model::LocalizedText::engine("yb_pg_stat_plans"),
        kind: culprit_model::workload::PlanHistoryKind::Cache,
        note: culprit_model::LocalizedText::engine("Retained cache periods are independent of statement statistics"),
        captured_plan_id: Some("-123".into()),
        captured_plan: Some(cached),
    });
    let query = q.id.clone();
    let engine = ws.roster().require(&engine_ids::YUGABYTE).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], ws.roster(), engine).unwrap();
    culprit_workspace::reports::save(&ws.reports().directory("native-cache").unwrap(), &report).unwrap();
    let plan = ws
        .execution()
        .query_plan(
            "native-cache",
            culprit_workspace::QueryPlanRequest {
                query_id: &query,
                plan_id: Some("-123"),
                report_id: Some(&report.snapshot.id),
            },
        )
        .await
        .unwrap()
        .into_plan();
    assert!(plan.facts().constants_redacted && plan.facts().estimated_cost_unavailable);
    assert!(plan.nodes().iter().all(|n| n.table_rows.is_none()));
    let view = plan.view.as_ref().unwrap();
    assert!(view.query.is_none());
    assert!(view.nodes.iter().all(|n| n.runs.is_none()
        && n.estimated_rows.is_none()
        && n.estimated_rows_for_runs.is_none()
        && n.rows_out.is_none()));
    assert!(plan.insights.as_ref().unwrap().items.iter().all(|i| i.fix_sql.is_none()));
    let _ = std::fs::remove_dir_all(home);
}

#[tokio::test]
async fn completion_uses_the_registered_catalog_and_retains_columns_when_a_supplement_fails() {
    let root = tempfile::tempdir().unwrap();
    let workspace = Workspace::open_in(root.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(|_, _| Ok(Box::new(Replay) as Box<dyn Provider>)),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                vec![],
            )
            .unwrap(),
        )
        .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "catalog".into(),
            input: "postgres://reader@replay.invalid:5432/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let catalog = workspace.execution().catalog(&workspace.connections().select("catalog").unwrap()).await.unwrap();
    assert_eq!(catalog.databases, ["replay-db"]);
    assert_eq!(catalog.tables.len(), 1);
    assert_eq!(catalog.tables[0].name, "replayed");
    assert_eq!(catalog.tables[0].columns[0].name, "id");
    assert!(catalog.truncated);
}

struct Marker(Arc<culprit_model::Roster>);

impl Check for Marker {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, _engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        CheckInfo {
            id: culprit_model::CheckId::parse("acme.marker").expect("declared check ID"),
            title: "Marker".into(),
            category: Category::Configuration,
            engines: vec![engine_ids::POSTGRES],
            requires: vec![Capability::TableStats],
            description: "Proves the plug-in ran.".into(),
        }
    }

    fn run_in(
        &self,
        snapshot: &Snapshot,
        engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        let owner = engine.resolved();
        let report = culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &self.0, owner).unwrap();
        let mut f = report.findings.into_iter().next().expect("the demo has findings");
        f.check = culprit_model::CheckId::parse("acme.marker").expect("declared check ID");
        f.id = culprit_model::FindingId::new(&f.check, "demo").expect("fixture finding ID");
        vec![f]
    }
}

/// Stands in for any engine implementation an embedder brings: here it replays a recorded snapshot.
pub(super) struct Replay;

#[async_trait]
impl ScanSource for Replay {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::POSTGRES)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Ok(recorded().server)
    }
    async fn acquire(
        &self,
        _connection: &str,
        _options: &SnapshotOptions,
    ) -> Result<culprit_core::SnapshotAcquisition> {
        culprit_core::SnapshotAcquisition::from_snapshot(recorded())
    }
}

impl ProviderReads for Replay {}

#[async_trait]
impl QuerySession for Replay {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(Error::invalid("replay has no plans"))
    }
    async fn live(&self) -> Result<LiveState> {
        Err(Error::invalid("replay has no live state"))
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        let rows = match sql {
            "/* culprit */ replay catalog columns" => {
                vec![["public", "replayed", "TABLE", "id", "integer"].map(serde_json::Value::from).to_vec()]
            }
            "/* culprit */ replay catalog databases" => vec![vec!["replay-db".into()]],
            "/* culprit */ replay optional tables" => return Err(Error::invalid("optional catalog unavailable")),
            _ => {
                assert!(limit <= culprit_model::limits::MAX_RESULT_ROWS);
                Vec::new()
            }
        };
        Ok(ResultSet { columns: vec![], rows, truncated: false, elapsed_ms: 0.0, messages: vec!["read".into()] })
    }
    async fn preview(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.run(sql, limit).await
    }
}

#[async_trait]
impl Provider for Replay {
    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        use culprit_protocol::editor::{EditorCatalogQueries, SupplementalCatalogQueries};
        Some(EditorCatalogQueries {
            columns: "/* culprit */ replay catalog columns",
            databases: "/* culprit */ replay catalog databases",
            supplemental: Some(SupplementalCatalogQueries {
                list_tables: "/* culprit */ replay optional tables",
                columns_for: |_| unreachable!("the optional catalog is unavailable"),
            }),
        })
    }
    async fn execute(&self, _: &str, limit: usize) -> Result<ResultSet> {
        assert!(limit <= culprit_model::limits::MAX_RESULT_ROWS);
        Ok(ResultSet {
            columns: vec![],
            rows: vec![],
            truncated: false,
            elapsed_ms: 0.0,
            messages: vec!["wrote".into()],
        })
    }
}

/// [`Replay`], explaining each recorded statement the way an engine would explain it now: its recorded plan, without the
/// marks a report's preparation puts on the plans of a scan from its catalog.
struct Explains;

#[async_trait]
impl ScanSource for Explains {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::POSTGRES)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Replay.probe().await
    }
    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        Replay.acquire(connection, options).await
    }
}

impl ProviderReads for Explains {}

#[async_trait]
impl QuerySession for Explains {
    async fn explain(&self, sql: &str, _: ExplainMode) -> Result<Plan> {
        let queries = recorded().workload.map(|w| w.queries).unwrap_or_default();
        queries
            .into_iter()
            .find(|q| q.text == sql)
            .and_then(|q| q.plan)
            .ok_or_else(|| Error::invalid("no plan recorded"))
    }
    async fn live(&self) -> Result<LiveState> {
        Replay.live().await
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        Replay.run(sql, limit).await
    }
}

#[async_trait]
impl Provider for Explains {
    async fn explain_hypothetical(&self, sql: &str, _indexes: &[String]) -> Result<Plan> {
        let mut plan = self.explain(sql, ExplainMode::Estimated).await?;
        plan.edit_portable(|plan_fields| {
            plan_fields.root.op = "Index Scan".into();
            plan_fields.root.kind = culprit_model::plan::NodeKind::Seek;
            let index = culprit_model::SqlIdent::new("<13542>btree_hypothetical_ix")?;
            plan_fields.root.index = Some(index.as_str().to_owned());
            plan_fields.root.names.index = Some(index);
            plan_fields.root.self_cost = (plan_fields.root.self_cost * 0.05).max(1.0);
            plan_fields.root.subtree_cost = plan_fields.root.self_cost;
            plan_fields.total_cost = plan_fields.root.self_cost;
            Ok(())
        })
        .unwrap();
        plan.facts_mut().virtual_indexes = vec!["<13542>btree_hypothetical_ix".into()];
        Ok(plan)
    }
    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        Replay.execute(sql, limit).await
    }
}

/// [`Replay`], explaining with the engine's own text: what a provider wrapping a driver Culprit doesn't ship returns
/// for PostgreSQL, a sort that spilled to disk, handed to Culprit's parser.
#[cfg(feature = "postgres")]
struct NativeText;

#[cfg(feature = "postgres")]
const SPILLED_SORT: &str = r#"[{"Plan": {
    "Node Type": "Sort", "Total Cost": 500.0, "Plan Rows": 100, "Actual Rows": 90000, "Actual Loops": 1,
    "Actual Total Time": 812.5, "Sort Key": ["created_at DESC"], "Sort Method": "external merge",
    "Sort Space Used": 20480, "Sort Space Type": "Disk",
    "Plans": [{"Node Type": "Seq Scan", "Relation Name": "events", "Total Cost": 400.0, "Plan Rows": 100,
        "Actual Rows": 90000, "Actual Loops": 1, "Actual Total Time": 300.0, "Filter": "(kind = 'click'::text)",
        "Rows Removed by Filter": 1910000}]
}, "Planning Time": 0.2, "Execution Time": 815.1}]"#;

#[cfg(feature = "postgres")]
#[async_trait]
impl ScanSource for NativeText {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::POSTGRES)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Replay.probe().await
    }
    async fn acquire(&self, connection: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        Replay.acquire(connection, options).await
    }
}

#[cfg(feature = "postgres")]
impl ProviderReads for NativeText {}

#[cfg(feature = "postgres")]
#[async_trait]
impl QuerySession for NativeText {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        crate::fixture_admission::parse_plan_fixture(SPILLED_SORT)
    }
    async fn live(&self) -> Result<LiveState> {
        Replay.live().await
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        Replay.run(sql, limit).await
    }
}

#[cfg(feature = "postgres")]
impl Provider for NativeText {}

// A plan carries its facts, whoever provides it: a plugin's native text goes through the parser a built-in provider
// uses, so its plan is read by the same facts (the sort's spill), never by its display properties.
#[cfg(feature = "postgres")]
#[tokio::test]
async fn a_plugin_hands_the_engines_plan_text_to_the_built_in_parser() {
    let home = temp_home("native-text");
    let ws = provisioned_workspace(home.clone(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(|_, _context| Ok(Box::new(NativeText) as Box<dyn Provider>)),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "wrapped".into(),
            input: "postgres://reader@replay.invalid:5432/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .expect("save connection");
    let plan = ws
        .execution()
        .explain(
            &ws.connections().select("wrapped").unwrap(),
            "SELECT * FROM events ORDER BY created_at DESC",
            ExplainMode::Estimated,
        )
        .await
        .expect("explained");
    assert_eq!((plan.root.facts().sort_space_kb, plan.root.facts().sort_on_disk), (Some(20480.0), Some(true)));
    assert_eq!(plan.facts().elapsed_ms, Some(815.1));
    let spill = culprit_core::analysis::plan_presentation::insights_in(
        culprit_core::analysis::plan_presentation::PlanInput::from_view(crate::fixture_admission::admit_plan(&plan)),
    )
    .unwrap()
    .items
    .into_iter()
    .find(|i| i.rule.as_str() == "spill")
    .expect("the spill");
    assert_eq!(spill.title, "The sort used 20.0 MB of temporary disk space");
    assert!(spill.fix_sql.is_none(), "the native spill does not establish a safe memory-setting value");
    let _ = std::fs::remove_dir_all(home);
}

fn recorded() -> Snapshot {
    serde_json::from_slice(&std::fs::read(fixture()).expect("fixture")).expect("snapshot")
}

#[derive(Clone, Copy)]
enum SharedResourceEvidence {
    Instance,
    MemoryClerks,
    None,
}

struct SharedResourceReplay {
    engine: EngineId,
    evidence: SharedResourceEvidence,
}

#[async_trait]
impl ScanSource for SharedResourceReplay {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(self.engine)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        unreachable!("the scan does not require a separate probe")
    }
    async fn acquire(&self, _: &str, options: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        assert!(options.collect_shared_resources);
        let file = fixture().with_file_name(format!("{}-demo.json", culprit_model::wire_name(&self.engine)));
        let mut snapshot: Snapshot = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        snapshot.options = Some(options.clone());
        match self.evidence {
            SharedResourceEvidence::Instance => {
                // By hand, because the setter refuses another engine's scan before its boundary can.
                snapshot.observations.push(culprit_core::Observation::new(
                    culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE,
                    culprit_model::MeasurementScope::Server,
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::InstanceResourcesRead(Box::new(instance_resources_read())),
                    )),
                ));
            }
            SharedResourceEvidence::MemoryClerks => {
                culprit_mssql::facts::scan::set_saved_section(
                    &mut snapshot,
                    culprit_mssql_portable::capture::LabelledSection::MemoryClerks,
                    Some(Box::new(memory_clerk_read())),
                )
                .unwrap();
            }
            SharedResourceEvidence::None => {}
        }
        culprit_core::SnapshotAcquisition::from_snapshot(snapshot)
    }
}

impl ProviderReads for SharedResourceReplay {}

#[async_trait]
impl QuerySession for SharedResourceReplay {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        unreachable!("the scan does not explain queries through the workspace")
    }
    async fn live(&self) -> Result<LiveState> {
        unreachable!("the scan does not poll Live")
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        unreachable!("the scan does not execute editor SQL")
    }
}

impl Provider for SharedResourceReplay {}

fn instance_resources_read() -> culprit_mssql::resources::instance::InstanceResourceRead {
    use culprit_model::coverage::StateSourceCoverage;
    use culprit_mssql::resources::instance::{INSTANCE_RESOURCES_SOURCE, InstanceResourceRead};
    use culprit_protocol::ObservationReadContext;
    let observation = serde_json::from_str(include_str!("../../../fixtures/instance-resources.native.json")).unwrap();
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_577_880_000);
    let read = InstanceResourceRead {
        context: ObservationReadContext::collector(time, time).unwrap(),
        source: StateSourceCoverage::collected(INSTANCE_RESOURCES_SOURCE.into(), 1),
        observation: Some(Box::new(observation)),
        read_complete: true,
    };
    assert!(read.is_valid());
    read
}

fn memory_clerk_read() -> culprit_core::telemetry::CapturedOperationalRead {
    use culprit_core::telemetry::*;
    use culprit_model::{
        CaptureIdentity, CaptureRevision,
        coverage::StateSourceCoverage,
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        plan::digest,
        time::SourceContinuity,
    };
    use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, SourcePartition};
    let resource = SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-clerk-namespace"),
        native: NativeIdentity::new("fixture-clerk-instance"),
    };
    let description = CollectionDescription {
        target: CollectionTarget::Shared(resource.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(resource), epoch: Some("fixture-process".into()) },
        source: "fixture-operational-reader".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 0,
            sources: vec![StateSourceCoverage::collected(
                culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(),
                0,
            )],
        }),
    };
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "c".repeat(32),
            revision: Some(CaptureRevision {
                outbox_id: "d".repeat(32),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        manifest_sha256: digest(b"fixture-clerk-manifest").into(),
        source_scope_id: description.captured_range().unwrap().scope_id,
    };
    culprit_core::telemetry::VerifiedOperationalRead::captured(description, capture, vec![], vec![], true)
        .unwrap()
        .into_read()
}

async fn scan_shared_resource_replay(
    engine: EngineId,
    evidence: SharedResourceEvidence,
) -> Result<Box<culprit_core::Report>> {
    let root = tempfile::tempdir().unwrap();
    let replay_engine = engine.clone();
    let registration = culprit_workspace::ProviderRegistration::new(
        engine.clone(),
        Arc::new(move |_, _| Ok(Box::new(SharedResourceReplay { engine: replay_engine.clone(), evidence }))),
        culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
        vec![],
    )
    .unwrap();
    let workspace =
        provisioned_workspace(root.path().join("workspace"), Arc::new(culprit_portable_roster::builtin_roster()))
            .with_provider(engine.clone(), registration)
            .unwrap();
    workspace.connections().add(crate::observed::fixture_reader("shop", &engine)).unwrap();
    let options = SnapshotOptions { collect_shared_resources: true, ..Default::default() };
    crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan("shop", &options, operation).await
    })
    .await
}

fn assert_shared_resource_fallbacks(snapshot: &Snapshot, expected: usize) {
    use culprit_core::source_id;
    use culprit_model::LocalizedText;
    let reason = LocalizedText::new(culprit_model::message!("provider.optional_source.unreported"));
    assert_eq!(
        snapshot
            .sources
            .iter()
            .filter(|item| item.source == source_id::SHARED_RESOURCE_DETAILS && item.reason.as_ref() == Some(&reason))
            .count(),
        expected
    );
    assert_eq!(
        snapshot
            .notes
            .iter()
            .filter(|note| note.collector == source_id::SHARED_RESOURCE_DETAILS && note.message == reason)
            .count(),
        expected
    );
}

#[tokio::test]
async fn a_plugged_in_provider_can_answer_shared_resources_with_matching_typed_coverage() {
    let report = scan_shared_resource_replay(engine_ids::MSSQL, SharedResourceEvidence::Instance).await.unwrap();
    let snapshot = &report.snapshot;
    assert_shared_resource_fallbacks(snapshot, 0);
    assert!(culprit_mssql::facts::scan::instance_resources(snapshot).unwrap().is_valid());
    assert!(snapshot.source_outcome(culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE).is_none());
}

#[tokio::test]
async fn a_plugged_in_provider_cannot_claim_another_engines_shared_resources() {
    use culprit_model::{error::ErrorDetail, error_detail::CollectionStop};

    // InstanceResourceRead is SQL Server evidence. The acquisition boundary rejects the
    // mismatched native owner before the workspace can record any optional-source fallback.
    let error = scan_shared_resource_replay(engine_ids::POSTGRES, SharedResourceEvidence::Instance).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
    let missing = scan_shared_resource_replay(engine_ids::POSTGRES, SharedResourceEvidence::None).await.unwrap();
    assert_shared_resource_fallbacks(&missing.snapshot, 1);
    assert!(missing.snapshot.source_outcome(culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE).is_none());
}

#[tokio::test]
async fn a_plugged_in_provider_can_answer_shared_resources_with_captured_memory_clerk_coverage() {
    let report = scan_shared_resource_replay(engine_ids::MSSQL, SharedResourceEvidence::MemoryClerks).await.unwrap();
    let snapshot = &report.snapshot;
    // The provider asked the source and got no clerk, which is an answer.
    let clerks = report.sections.section("memory_clerks").unwrap();
    assert_eq!(clerks.header.status, culprit_model::SectionStatus::Empty);
    assert_eq!(clerks.header.observed_rows, Some(0));
    assert!(snapshot.source_outcome(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id).is_none());
    assert_shared_resource_fallbacks(snapshot, 0);
    let no_read = scan_shared_resource_replay(engine_ids::MSSQL, SharedResourceEvidence::None).await.unwrap();
    assert_shared_resource_fallbacks(&no_read.snapshot, 1);
}

#[test]
fn plugged_in_checks_reach_listing_and_offline_analysis() {
    let home = temp_home("checks");
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap());
    let ws = provisioned_workspace(home.clone(), roster.clone()).with_check(Arc::new(Marker(roster)));
    assert!(ws.checks().iter().any(|c| c.id == "acme.marker"));
    let report = ws.reports().analyze_file(&fixture()).expect("analyze");
    assert!(report.findings.iter().any(|f| f.id == "acme.marker:demo"));
    let _ = std::fs::remove_dir_all(home);
}

#[tokio::test]
async fn testing_an_unsaved_connection_uses_its_provider_without_persisting_it() {
    let home = temp_home("test-connection");
    let ws = provisioned_workspace(home.clone(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(|_, _context| Ok(Box::new(Replay) as Box<dyn Provider>)),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    let new = NewConnection {
        name: "unsaved".into(),
        input: "postgres://reader@replay.invalid:5432/demo".into(),
        auth: Some(AuthKind::NONE),
        ..Default::default()
    };
    assert_eq!(
        crate::observed::run(&ws, ProviderReadKind::Probe, async |operation| ws
            .connections()
            .probe(culprit_workspace::ProbeRequest::Draft(&new), operation)
            .await)
        .await
        .expect("test unsaved connection")
        .engine,
        engine_ids::POSTGRES
    );
    assert!(ws.connections().list().unwrap().is_empty());
    assert_eq!(
        crate::observed::run(&ws, ProviderReadKind::Probe, async |operation| ws
            .connections()
            .probe(culprit_workspace::ProbeRequest::Saved("unsaved"), operation)
            .await)
        .await
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    );
    let _ = std::fs::remove_dir_all(home);
}

#[tokio::test]
async fn a_plugged_in_provider_serves_a_full_scan() {
    let home = temp_home("provider");
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap());
    let ws = provisioned_workspace(home.clone(), roster.clone())
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(|_, _context| Ok(Box::new(Replay) as Box<dyn Provider>)),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap()
        .with_check(Arc::new(Marker(roster)));
    ws.connections()
        .add(NewConnection {
            name: "replayed".into(),
            input: "postgres://reader@replay.invalid:5432/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .expect("save connection");

    assert_eq!(
        crate::observed::run(&ws, ProviderReadKind::Probe, async |operation| ws
            .connections()
            .probe(culprit_workspace::ProbeRequest::Saved("replayed"), operation)
            .await)
        .await
        .expect("probe")
        .engine,
        engine_ids::POSTGRES
    );
    let report = crate::observed::run(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("replayed", &SnapshotOptions::default(), operation).await
    })
    .await
    .expect("scan through the plugged-in provider");
    assert_eq!(report.snapshot.connection, "replayed");
    assert!(report.findings.iter().any(|f| f.check == "filtered-scan"), "built-in checks ran on the replayed snapshot");
    assert!(report.findings.iter().any(|f| f.id == "acme.marker:demo"), "plugged-in checks ran too");
    let saved = ws.reports().latest("replayed", Default::default()).expect("read back").expect("report was stored");
    assert_eq!(saved.snapshot.id, report.snapshot.id);
    let _ = std::fs::remove_dir_all(home);
}

// A plan fetched apart from the scan (a stored plan, or one explained when it is opened) reads the way the report's own
// plans do: marked with the latest scan's catalog, such as the indexes on a table it scans.
#[tokio::test]
async fn a_plan_opened_from_a_report_reads_with_the_reports_catalog() {
    let home = temp_home("plan");
    let ws = provisioned_workspace(home.clone(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(|_, _context| Ok(Box::new(Explains) as Box<dyn Provider>)),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "replayed".into(),
            input: "postgres://reader@replay.invalid:5432/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .expect("save connection");
    let report = crate::observed::run(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("replayed", &SnapshotOptions::default(), operation).await
    })
    .await
    .expect("scan");
    let marked =
        |plan: &Plan| plan.nodes().iter().any(|n| n.props.contains_key(culprit_plans::insights::TABLE_INDEXES));
    let q = report
        .snapshot
        .workload
        .as_ref()
        .and_then(|w| w.queries.iter().find(|q| q.plan.as_ref().is_some_and(marked)))
        .expect("a scan the report's catalog marks");
    let explained = Explains.explain(&q.text, ExplainMode::Estimated).await.expect("explained");
    assert!(!marked(&explained), "the engine's plan has no catalog marks of its own");
    let plan = ws
        .execution()
        .query_plan("replayed", culprit_workspace::QueryPlanRequest { query_id: &q.id, plan_id: None, report_id: None })
        .await
        .expect("plan")
        .into_plan();
    assert!(marked(&plan), "{:?}", plan.nodes().iter().map(|n| &n.props).collect::<Vec<_>>());
    let _ = std::fs::remove_dir_all(home);
}

#[tokio::test]
async fn advice_and_fetched_plans_follow_the_selected_report_not_the_latest_pointer() {
    let home = temp_home("selected-report");
    let ws = provisioned_workspace(home.clone(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(|_, _context| Ok(Box::new(Explains) as Box<dyn Provider>)),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "replayed".into(),
            input: "postgres://reader@replay.invalid:5432/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let mut snapshot = recorded();
    snapshot.id = "20260828T120000.000Z".into();
    snapshot.connection = "replayed".into();
    let owner = ws.roster().require(&engine_ids::POSTGRES).unwrap();
    let selected = culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], ws.roster(), owner).unwrap();
    let q = selected.snapshot.queries().iter().find(|q| q.plan.is_some() && q.executions > 1.0).unwrap();
    let dir = ws.reports().directory("replayed").unwrap();
    culprit_workspace::reports::save(&dir, &selected).unwrap();
    snapshot.id = "20260828T130000.000Z".into();
    snapshot.workload = None;
    let latest = culprit_core::analysis::analyze_admitted(snapshot, &[], ws.roster(), owner).unwrap();
    culprit_workspace::reports::save(&dir, &latest).unwrap();
    let actual =
        ws.reports().index_advice("replayed", culprit_workspace::ReportTarget::Exact(&selected.snapshot.id)).unwrap();
    let expected = ws.reports().index_advice_for_report(selected.clone()).unwrap();
    assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(expected).unwrap());
    assert_ne!(
        serde_json::to_value(ws.reports().index_advice("replayed", Default::default()).unwrap()).unwrap(),
        serde_json::to_value(
            ws.reports()
                .index_advice("replayed", culprit_workspace::ReportTarget::Exact(&selected.snapshot.id))
                .unwrap()
        )
        .unwrap()
    );
    let plan = ws
        .execution()
        .query_plan(
            "replayed",
            culprit_workspace::QueryPlanRequest {
                query_id: &q.id,
                plan_id: None,
                report_id: Some(&selected.snapshot.id),
            },
        )
        .await
        .unwrap()
        .into_plan();
    assert!(plan.insights.is_some());
    assert!(
        ws.execution()
            .query_plan(
                "replayed",
                culprit_workspace::QueryPlanRequest { query_id: &q.id, plan_id: None, report_id: None }
            )
            .await
            .is_err(),
        "latest has no such query"
    );
    assert!(
        ws.execution()
            .query_plan(
                "replayed",
                culprit_workspace::QueryPlanRequest {
                    query_id: &q.id,
                    plan_id: Some("999999"),
                    report_id: Some(&selected.snapshot.id)
                }
            )
            .await
            .is_err(),
        "a missing requested variant must not be silently replaced"
    );
    for id in ["missing", "../latest", "../../other/20260828T120000.000Z"] {
        assert!(ws.reports().index_advice("replayed", culprit_workspace::ReportTarget::Exact(id)).is_err(), "{id}");
    }
    assert!(
        ws.reports()
            .index_advice("another-connection", culprit_workspace::ReportTarget::Exact(&selected.snapshot.id))
            .is_err()
    );
    std::fs::remove_dir_all(home).unwrap();
}

#[tokio::test]
async fn reads_run_freely_and_production_writes_need_confirmation() {
    assert_eq!(
        Explains.preview("SELECT 1", 1).await.unwrap_err().code,
        ErrorCode::Unsupported,
        "An external provider must opt into short-budget previews, never fall back to long-running execution"
    );
    let home = temp_home("run");
    let ws = provisioned_workspace(home.clone(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(|_, _context| Ok(Box::new(Replay) as Box<dyn Provider>)),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    for (name, environment) in [("prod", Environment::Production), ("dev", Environment::Development)] {
        ws.connections()
            .add(NewConnection {
                name: name.into(),
                input: "postgres://reader@replay.invalid:5432/demo".into(),
                auth: Some(AuthKind::NONE),
                environment,
                ..Default::default()
            })
            .expect("save connection");
    }
    let path = |r: ResultSet| r.messages[0].clone();
    let mut preview = culprit_model::sql::TablePreviewOptions {
        schema: "public".into(),
        table: "orders".into(),
        filter: Some("id > 1".into()),
        order: Some(culprit_model::sql::ColumnSort {
            column: "id".into(),
            direction: culprit_model::sql::SortDirection::Desc,
        }),
        limit: 100,
    };
    for name in ["prod", "dev"] {
        let result = ws.execution().preview_table(&ws.connections().select(name).unwrap(), &preview).await.unwrap();
        assert_eq!(path(result.result), "read", "Table previews always use the read-only provider path");
        assert!(result.sql.ends_with("ORDER BY \"id\" DESC LIMIT 100"));
    }
    preview.filter = Some("1=1); DELETE FROM orders; --".into());
    assert!(ws.execution().preview_table(&ws.connections().select("dev").unwrap(), &preview).await.is_err());
    preview.filter = Some("pg_advisory_lock(1) IS NULL".into());
    assert_eq!(
        ws.execution().preview_table(&ws.connections().select("dev").unwrap(), &preview).await.unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(path(ws.execution().run("prod", "SELECT * FROM orders", 10, false).await.unwrap()), "read");
    assert_eq!(path(ws.execution().run("prod", "SELECT * FROM orders", usize::MAX, false).await.unwrap()), "read");
    assert_eq!(
        path(ws.execution().run("dev", "DELETE FROM orders WHERE id = 1", usize::MAX, false).await.unwrap()),
        "wrote"
    );
    let refused = ws.execution().run("prod", "DELETE FROM orders", 10, false).await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::ConfirmationRequired);
    assert!(refused.hint.unwrap().contains("every row"));
    assert_eq!(path(ws.execution().run("prod", "DELETE FROM orders WHERE id = 1", 10, true).await.unwrap()), "wrote");
    assert_eq!(
        path(ws.execution().run("dev", "UPDATE orders SET note = '' WHERE id = 1", 10, false).await.unwrap()),
        "wrote"
    );

    ws.queries()
        .put(SaveQuery {
            name: "Purge one".into(),
            sql: "DELETE FROM orders WHERE id = 1".into(),
            connection: Some("prod".into()),
            ..Default::default()
        })
        .unwrap();
    let saved = ws.execution().run_saved("purge ONE", None, 10, false).await.unwrap_err();
    assert_eq!(saved.code, ErrorCode::ConfirmationRequired, "saved queries follow the same rule");
    assert_eq!(path(ws.execution().run_saved("Purge one", Some("dev"), 10, false).await.unwrap()), "wrote");
    assert!(ws.queries().get("Purge one").unwrap().last_run_at.is_some());
    let _ = std::fs::remove_dir_all(home);
}

#[tokio::test]
async fn a_plugin_explains_a_statement_with_a_virtual_index_and_never_gets_other_ddl() {
    let home = temp_home("virtual-index");
    let ws = provisioned_workspace(home.clone(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(|_, _context| Ok(Box::new(Explains) as Box<dyn Provider>)),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "replayed".into(),
            input: "postgres://reader@replay.invalid:5432/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();

    let q = recorded().workload.unwrap().queries.into_iter().find(|q| q.plan.is_some()).unwrap();
    let connections = ws.connections();
    let replayed = connections.select("replayed").unwrap();
    let source = ws.local_saved_report_for(&replayed).unwrap();
    let refused = source.explain_hypothetical(&q.text, &["DROP TABLE orders".into()]).await.unwrap_err();
    assert_eq!(refused.message, culprit_model::t!("engine.execution.not_an_index"));

    let index = "CREATE INDEX CONCURRENTLY ix_test ON public.orders (customer_id)".to_string();
    let plan = source.explain_hypothetical(&q.text, &[index]).await.unwrap();
    assert_eq!(plan.facts().virtual_indexes, vec!["<13542>btree_hypothetical_ix"]);
    assert_eq!(plan.root.index.as_deref(), Some("<13542>btree_hypothetical_ix"));
    let _ = std::fs::remove_dir_all(home);
}

struct ObservedRecordedRequest {
    source_id: Option<String>,
    native_identity: Option<culprit_model::identity::NativeQueryIdentity>,
}
#[derive(Clone)]
struct RecordedRequestProvider {
    requests: Arc<std::sync::Mutex<Vec<ObservedRecordedRequest>>>,
    query_log: bool,
}
#[async_trait]
impl ScanSource for RecordedRequestProvider {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::POSTGRES)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Replay.probe().await
    }
    async fn acquire(
        &self,
        _connection: &str,
        _options: &SnapshotOptions,
    ) -> Result<culprit_core::SnapshotAcquisition> {
        let mut snapshot = recorded();
        let workload = snapshot.workload.as_mut().unwrap();
        workload.kind = Some(if self.query_log {
            culprit_model::WorkloadKind::QueryLog
        } else {
            culprit_model::WorkloadKind::StatementStats
        });
        let query = workload.queries.first_mut().unwrap();
        query.id = "opaque/model/id/that-is-not-native".into();
        query.plan = None;
        query.plan_id = None;
        query.plans.clear();
        query.plan_history = None;
        query.native_identity = (!self.query_log).then(|| culprit_model::identity::NativeQueryIdentity {
            query_id: "-777".into(),
            qualifiers: std::collections::BTreeMap::from([
                ("userid".into(), "10".into()),
                ("dbid".into(), "42".into()),
                ("toplevel".into(), "true".into()),
                ("postmaster_started_at".into(), "2026-11-21T00:00:00.000001Z".into()),
                ("stats_since".into(), "2026-11-21T00:00:00.000002Z".into()),
            ]),
        });
        culprit_core::SnapshotAcquisition::from_snapshot(snapshot)
    }
}

impl ProviderReads for RecordedRequestProvider {}

#[async_trait]
impl QuerySession for RecordedRequestProvider {
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        Explains.explain(sql, mode).await
    }
    async fn live(&self) -> Result<LiveState> {
        Replay.live().await
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        Replay.run(sql, limit).await
    }
}

#[async_trait]
impl Provider for RecordedRequestProvider {
    async fn explain_recorded(&self, statement: culprit_protocol::RecordedStatement<'_>) -> Result<Plan> {
        self.requests.lock().unwrap().push(ObservedRecordedRequest {
            source_id: statement.source_id().map(str::to_owned),
            native_identity: statement.native_identity().cloned(),
        });
        Explains.explain(statement.sql(), ExplainMode::Estimated).await
    }
    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        Replay.execute(sql, limit).await
    }
}

async fn recorded_request(query_log: bool) {
    let home = temp_home(if query_log { "recorded-log-request" } else { "recorded-native-request" });
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed = requests.clone();
    let ws = provisioned_workspace(home.clone(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(move |_, _| {
                    Ok(Box::new(RecordedRequestProvider { requests: observed.clone(), query_log }) as Box<dyn Provider>)
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "recorded".into(),
            input: "postgres://reader@replay.invalid:5432/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let report = crate::observed::run(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("recorded", &SnapshotOptions::default(), operation).await
    })
    .await
    .unwrap();
    let query =
        report.snapshot.queries().iter().find(|query| query.id == "opaque/model/id/that-is-not-native").unwrap();
    let expected = query.native_identity.clone();
    ws.execution()
        .query_plan(
            "recorded",
            culprit_workspace::QueryPlanRequest { query_id: &query.id, plan_id: None, report_id: None },
        )
        .await
        .unwrap()
        .into_plan();
    let calls = requests.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].source_id, (!query_log).then(|| query.id.clone()));
    assert_eq!(calls[0].native_identity, expected);
    drop(calls);
    let _ = std::fs::remove_dir_all(home);
}
#[tokio::test]
async fn recorded_plan_request_preserves_opaque_model_id_and_every_native_dimension() {
    recorded_request(false).await;
}
#[tokio::test]
async fn query_log_plan_continuation_remains_explicitly_unscoped_without_native_identity() {
    recorded_request(true).await;
}

pub(super) struct CloudPostureStub {
    pub(super) fail: bool,
}

#[async_trait]
impl culprit_cloud::PostureProvider for CloudPostureStub {
    fn name(&self) -> &str {
        "stub-cloud-posture"
    }
    fn recognizes(&self, conn: &culprit_cloud::CloudConnection) -> bool {
        conn.host.ends_with(".posture.invalid")
    }
    async fn read_posture(&self, _: &culprit_cloud::CloudConnection) -> Result<culprit_cloud::CloudPosture> {
        if self.fail {
            return Err(Error::new(ErrorCode::PermissionDenied, "private-posture-error-781")
                .with_hint("private-posture-hint-942"));
        }
        Ok(culprit_model::posture::PostureSnapshot {
            public_network_access: Some(true),
            tls_enforced: Some(false),
            backup_retention_days: Some(2),
            ..Default::default()
        }
        .into())
    }
}

pub(super) fn assert_private_posture_diagnostic_absent(snapshot: &culprit_core::SnapshotDraft) {
    let encoded = serde_json::to_string(snapshot).unwrap();
    assert!(!encoded.contains("private-posture-error-781"));
    assert!(!encoded.contains("private-posture-hint-942"));
    let note = snapshot.notes.iter().find(|note| note.collector == culprit_model::POSTURE_SOURCE).unwrap();
    let message = note.message.source().expect("a recorded cloud failure category");
    assert!(message.is_catalog_message());
    assert_eq!(note.message.text(), message.render());
}

struct DbPostureReplay;

#[async_trait]
impl ScanSource for DbPostureReplay {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::POSTGRES)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Replay.probe().await
    }
    async fn acquire(
        &self,
        _connection: &str,
        _options: &SnapshotOptions,
    ) -> Result<culprit_core::SnapshotAcquisition> {
        let mut s = recorded();
        s.environment = Environment::Production;
        s.set_posture(Some(Box::new(culprit_model::posture::PostureSnapshot {
            unencrypted_sessions: Some(3),
            ..Default::default()
        })));
        culprit_core::SnapshotAcquisition::from_snapshot(s)
    }
}

impl ProviderReads for DbPostureReplay {}

#[async_trait]
impl QuerySession for DbPostureReplay {
    async fn explain(&self, sql: &str, mode: ExplainMode) -> Result<Plan> {
        Replay.explain(sql, mode).await
    }
    async fn live(&self) -> Result<LiveState> {
        Replay.live().await
    }
    async fn run(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        Replay.run(sql, limit).await
    }
}

impl Provider for DbPostureReplay {}

#[tokio::test]
async fn plugged_in_posture_provider_merges_with_db_posture_and_never_fails_scans_on_cloud_error() {
    let home = temp_home("posture-provider");
    let ws = provisioned_workspace(home.clone(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(|_, _| Ok(Box::new(DbPostureReplay) as Box<dyn Provider>)),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap()
        .with_posture_provider(Arc::new(CloudPostureStub { fail: false }));
    ws.connections()
        .add(NewConnection {
            name: "cloud-prod".into(),
            input: "postgres://reader@orders.posture.invalid:5432/demo".into(),
            auth: Some(AuthKind::NONE),
            environment: Environment::Production,
            ..Default::default()
        })
        .unwrap();

    let report = crate::observed::run(&ws, ProviderReadKind::Scan, async |operation| {
        ws.scan("cloud-prod", &SnapshotOptions::default(), operation).await
    })
    .await
    .expect("scan succeeds with merged posture");
    let posture = report.snapshot.posture().expect("posture populated");
    assert_eq!(posture.unencrypted_sessions, Some(3), "DB-observed unencrypted sessions preserved");
    assert_eq!(posture.public_network_access, Some(true), "cloud-observed public endpoint merged");
    assert_eq!(posture.backup_retention_days, Some(2));
    assert!(report.findings.iter().any(|f| f.check == "public-endpoint"));
    assert!(report.findings.iter().any(|f| f.check == "unencrypted-connections"));
    assert!(report.findings.iter().any(|f| f.check == "backup-retention-short"));

    let failing_ws =
        provisioned_workspace(home.join("failing"), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_provider(
                engine_ids::POSTGRES,
                culprit_workspace::ProviderRegistration::new(
                    engine_ids::POSTGRES,
                    Arc::new(|_, _| Ok(Box::new(DbPostureReplay) as Box<dyn Provider>)),
                    culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            )
            .unwrap()
            .with_posture_provider(Arc::new(CloudPostureStub { fail: true }));
    failing_ws
        .connections()
        .add(NewConnection {
            name: "cloud-denied".into(),
            input: "postgres://reader@orders.posture.invalid:5432/demo".into(),
            auth: Some(AuthKind::NONE),
            environment: Environment::Production,
            ..Default::default()
        })
        .unwrap();
    let degraded = crate::observed::run(&failing_ws, ProviderReadKind::Scan, async |operation| {
        failing_ws.scan("cloud-denied", &SnapshotOptions::default(), operation).await
    })
    .await
    .expect("cloud posture failure must never fail a scan");
    assert_private_posture_diagnostic_absent(&degraded.snapshot);
    let note = degraded.snapshot.notes.iter().find(|note| note.collector == culprit_model::POSTURE_SOURCE).unwrap();
    assert!(degraded.snapshot.posture().unwrap().coverage_notes.contains(&note.message));
    assert!(
        degraded.findings.iter().any(|f| f.check == "unencrypted-connections"),
        "DB-observed posture findings still evaluate when cloud control-plane posture is denied"
    );
    let _ = std::fs::remove_dir_all(home);
}

#[tokio::test]
async fn missing_driver_refuses_before_reading_secrets_minting_tokens_or_opening_tunnels() {
    use culprit_workspace::secrets::{Memory, SecretStore};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NO_DRIVER_ID: culprit_model::EngineId = culprit_model::EngineId::from_static("fixture-plugin-nodriver");
    static NO_DRIVER_PROFILE: std::sync::OnceLock<&'static culprit_model::Profile> = std::sync::OnceLock::new();
    let nodriver_profile = *NO_DRIVER_PROFILE.get_or_init(|| {
        let base = culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap().spec();
        Box::leak(Box::new(culprit_model::Profile {
            id: &NO_DRIVER_ID,
            debug_name: "FixturePluginNoDriver",
            products: base.products,
            connection: base.connection,
            plan: base.plan,
            grammar: base.grammar,
            catalog: base.catalog,
            capabilities: base.capabilities,
            reporting: base.reporting,
        }))
    });
    let roster = Arc::new(culprit_model::Roster::new([nodriver_profile], &[&NO_DRIVER_ID]).unwrap());

    struct CountingSecrets {
        inner: Memory,
        reads: Arc<AtomicUsize>,
        writes: Arc<AtomicUsize>,
    }
    impl SecretStore for CountingSecrets {
        fn get(&self, account: &str) -> Result<Option<culprit_model::Secret>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.get(account)
        }
        fn set(&self, account: &str, secret: &culprit_model::Secret) -> Result<()> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.inner.set(account, secret)
        }
        fn delete(&self, account: &str) -> Result<()> {
            self.inner.delete(account)
        }
    }
    struct CountingTokens(Arc<AtomicUsize>);
    #[async_trait]
    impl culprit_auth::DatabaseTokenProvider for CountingTokens {
        fn auth_kind(&self) -> AuthKind {
            AuthKind::ENTRA
        }
        async fn database_token(
            &self,
            _: culprit_auth::DatabaseTokenRequest<'_>,
        ) -> Result<culprit_auth::DatabaseCredential> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Error::internal("token provider must not be called when driver is absent"))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let shared_memory = Memory::default();
    let seed_writes = Arc::new(AtomicUsize::new(0));
    let seeder = Workspace::open_in(dir.path(), roster.clone())
        .with_secrets(Arc::new(CountingSecrets {
            inner: Memory::default(),
            reads: Arc::new(AtomicUsize::new(0)),
            writes: seed_writes.clone(),
        }))
        .unwrap()
        .with_provider(
            NO_DRIVER_ID.clone(),
            culprit_workspace::ProviderRegistration::new(
                NO_DRIVER_ID.clone(),
                Arc::new(|_, _| Err(Error::internal("seeder factory must not run"))),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                vec![],
            )
            .unwrap(),
        )
        .unwrap();

    seeder
        .connections()
        .add(NewConnection {
            name: "nodriver-pw".into(),
            input: "canary-db-host.invalid:5432".into(),
            engine: Some(NO_DRIVER_ID.clone()),
            database: Some("orders".into()),
            user: Some("canary_secret_user".into()),
            password: Some("canary-pw-secret".into()),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    seeder
        .connections()
        .add(NewConnection {
            name: "nodriver-token".into(),
            input: "canary-db-host.invalid:5432".into(),
            engine: Some(NO_DRIVER_ID.clone()),
            database: Some("orders".into()),
            user: Some("canary_secret_user".into()),
            auth: Some(AuthKind::ENTRA),
            ..Default::default()
        })
        .unwrap();

    let secret_reads = Arc::new(AtomicUsize::new(0));
    let secret_writes = Arc::new(AtomicUsize::new(0));
    let token_calls = Arc::new(AtomicUsize::new(0));
    let ws = Workspace::open_in(dir.path(), roster)
        .with_secrets(Arc::new(CountingSecrets {
            inner: shared_memory,
            reads: secret_reads.clone(),
            writes: secret_writes.clone(),
        }))
        .unwrap()
        .with_database_tokens(Arc::new(CountingTokens(token_calls.clone())))
        .unwrap();

    let assert_clean = |error: &Error| {
        assert_eq!(error.code, ErrorCode::Unsupported);
        let encoded = serde_json::to_string(error).unwrap();
        for canary in [
            "canary-db-host.invalid",
            "canary_secret_user",
            "canary-pw-secret",
            "canary-bastion.invalid",
            "postgres://",
        ] {
            assert!(!encoded.contains(canary), "refusal leaked {canary}: {encoded}");
        }
    };

    for name in ["nodriver-pw", "nodriver-token"] {
        let probe_err = crate::observed::run(&ws, ProviderReadKind::Probe, async |op| {
            ws.connections().probe(culprit_workspace::ProbeRequest::Saved(name), op).await
        })
        .await
        .unwrap_err();
        assert_clean(&probe_err);

        let settings_err = crate::observed::run(&ws, ProviderReadKind::Probe, async |op| {
            ws.connections()
                .probe(
                    culprit_workspace::ProbeRequest::Settings {
                        name,
                        settings: &culprit_workspace::ConnectionSettings {
                            environment: Environment::Production,
                            security: None,
                        },
                    },
                    op,
                )
                .await
        })
        .await
        .unwrap_err();
        assert_clean(&settings_err);

        let ssh_err = crate::observed::run(&ws, ProviderReadKind::Probe, async |op| {
            ws.connections()
                .probe(
                    culprit_workspace::ProbeRequest::Ssh {
                        name,
                        ssh: Some(culprit_protocol::connection::SshConfig {
                            destination: "canary-bastion.invalid".into(),
                            port: None,
                            identity_file: None,
                        }),
                    },
                    op,
                )
                .await
        })
        .await
        .unwrap_err();
        assert_clean(&ssh_err);

        let scan_err = crate::observed::run(&ws, ProviderReadKind::Scan, async |op| {
            ws.scan(name, &SnapshotOptions::default(), op).await
        })
        .await
        .unwrap_err();
        assert_clean(&scan_err);
    }

    let set_pw_err = ws.connections().set_password("nodriver-pw", &"canary-pw-secret".into()).unwrap_err();
    assert_clean(&set_pw_err);

    let draft = NewConnection {
        name: "draft-nodriver".into(),
        input: "canary-db-host.invalid:5432".into(),
        engine: Some(NO_DRIVER_ID.clone()),
        database: Some("orders".into()),
        user: Some("canary_secret_user".into()),
        auth: Some(AuthKind::ENTRA),
        ..Default::default()
    };
    let draft_validate_err = ws.connections().validate_draft(&draft).unwrap_err();
    assert_clean(&draft_validate_err);

    let draft_err = crate::observed::run(&ws, ProviderReadKind::Probe, async |op| {
        ws.connections().probe(culprit_workspace::ProbeRequest::Draft(&draft), op).await
    })
    .await
    .unwrap_err();
    assert_clean(&draft_err);

    assert_eq!(secret_reads.load(Ordering::SeqCst), 0, "missing driver must not read SecretStore");
    assert_eq!(secret_writes.load(Ordering::SeqCst), 0, "missing driver must not write SecretStore");
    assert_eq!(token_calls.load(Ordering::SeqCst), 0, "missing driver must not mint tokens");
}

mod editor_catalog_pins;

#[tokio::test]
async fn provider_defaults_preserve_canonical_refusals_and_hints() {
    fn check<T>(result: Result<T>, message: &str, hint: Option<&str>) {
        use culprit_model::i18n::Message;

        let Err(error) = result else { panic!("an unsupported operation succeeded") };
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert_eq!(error.message, message);
        assert_eq!(error.hint.as_deref(), hint);
        assert!(matches!(error.message_source(), Message::Catalog { .. }));
        if hint.is_some() {
            assert!(matches!(error.hint_source(), Some(Message::Catalog { .. })));
        }
    }

    let provider = DbPostureReplay;
    let engine = culprit_model::engine_access::EngineAccess::admitted(provider.engine());
    let target = crate::session_actions::support::target(engine_ids::POSTGRES, "42");
    check(
        provider.explain_hypothetical("SELECT 1", &[]).await,
        "PostgreSQL does not support virtual index planning (--with-index)",
        None,
    );
    check(
        provider.preview("SELECT 1", 1).await,
        "Quick table previews aren't available with this provider",
        Some("Open the query in the SQL editor for this connection"),
    );
    check(provider.lock_waits().await, "This provider cannot report which locks waiting sessions requested.", None);
    check(provider.query_progress("42", false).await, "PostgreSQL can't report a running statement's progress", None);
    check(
        provider.interrupt_session(&target, culprit_model::SessionAction::Cancel).await,
        "PostgreSQL sessions can't be ended from Culprit",
        None,
    );
    check(
        provider.recorded_changes_in("2026-01-01T00:00:00Z", engine).await,
        "PostgreSQL doesn't date schema changes",
        None,
    );
}
