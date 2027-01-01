use culprit_clickhouse_knowledge::own_conditions::{ClickhouseCondition, ClickhouseConditionFamily};
use culprit_clickhouse_knowledge::{
    evidence::{
        ClickHouseIncident, ClickHouseInvestigation, ClickHouseObservation, ClickHousePressureEvent,
        ClickHouseQueryResources, ClickHouseRequestIdentity, ClickhouseFact,
    },
    health::original::ClickHouseOriginalCondition,
    reads::{DeclaredRead, plan_comparison::PlanComparison},
};
use culprit_core::telemetry::{EngineCondition, EngineConditionSource};
use culprit_model::{
    error_detail::CollectionStop,
    interactive::ExplainMode,
    plan::{DefinitionPayload, digest},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::{AnyNativePlan, BuiltinPlan as Plan};
use culprit_protocol::{CollectionSubject, SourceShutdown, TelemetryStream, connection::ConnectionSpec};
use culprit_protocol::{own_rows::Lends, recipes::recipe_catalog_is_valid};
use std::{collections::BTreeSet, env};

use super::*;
use crate::ScanSource;
use crate::{ProviderReadObservation, SourceProfileAdmission, TelemetryRequest};
use crate::{ProviderReads, QuerySession, TelemetryProvider};
use culprit_core::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::{Capability, SharedResourceIdentity, SharedResourceKind, WorkloadKind};
use culprit_portable_roster::engine_ids;

mod running;
mod saved_texts;
mod searched;

/// What ClickHouse measured about the runs of the statement at this place.
fn own_costs(checked: &culprit_core::Snapshot, position: usize) -> &ClickHouseQueryResources {
    checked.native().workload.queries[&position].costs.as_ref().unwrap().lend().unwrap()
}

/// The row of ClickHouse in this record.
fn observed(record: &TelemetryRecord) -> Option<&ClickHouseObservation> {
    Lends::<ClickhouseFact>::lend(record.operational()?)?.observation()
}

/// A request for the server's own record of this execution.
fn selection_of(focus: Box<ClickHouseInvestigation>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Operational,
        ClickhouseFact::ClickHouseInvestigationScope { focus },
    )
}

fn open(spec: &ConnectionSpec) -> Result<ClickHouseBinding> {
    let owner = culprit_portable_roster::builtin_roster().require(&engine_ids::CLICKHOUSE)?;
    ClickHouseBinding::open(spec, owner, crate::ProviderReadContext::unobserved())
}

/// `system.processes` has no column about locks, so no chain in this read means that nobody asked.
#[test]
fn a_live_read_never_says_that_nobody_waits() {
    let engine = culprit_portable_roster::builtin_roster().require(&engine_ids::CLICKHOUSE).unwrap();
    let notes = vec![culprit_model::message!("provider.clickhouse.live").into()];
    let read = LiveProcessesRead { taken_at: "2026-10-11T12:00:00Z".into(), processes: vec![], notes };
    let mut live = live_state(read, engine.grammar());
    live.finish_read(engine.spec());
    assert!(live.finished.blocking_incomplete);
}

#[test]
fn every_declared_recipe_opens_its_own_read_without_native_work() {
    use culprit_clickhouse_host::native::{CaptureSelection, RecipeKind, declared_recipes};
    // The saved read of one running query.
    let saved: CollectionDescription =
        serde_json::from_str(include_str!("../../../../../fixtures/retained/clickhouse_source.json")).unwrap();
    let descriptors = recipes::telemetry_recipes();
    assert!(recipe_catalog_is_valid(&descriptors));
    let connection = ConnectionSpec {
        engine: Some(engine_ids::CLICKHOUSE),
        host: "fixture.invalid".into(),
        database: Some("sales".into()),
        ..Default::default()
    };
    let provider = open(&connection).unwrap();
    for (declared, descriptor) in declared_recipes().zip(&descriptors) {
        let mut subject = CollectionSubject::Database;
        let selection = match declared.kind {
            RecipeKind::Operational => CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
            RecipeKind::Activity => CollectionSelection::plain_activity(),
            RecipeKind::NodeHealth => {
                subject = CollectionSubject::Shared {
                    resource: SharedResourceIdentity {
                        engine: engine_ids::CLICKHOUSE,
                        kind: SharedResourceKind::Node,
                        namespace: NativeIdentity::new("fixture-cluster"),
                        native: NativeIdentity::new("node-a"),
                    },
                };
                CollectionSelection::plain_snapshot(SnapshotDataset::Operational)
            }
            RecipeKind::RecordedExecution => {
                let mut target = saved.target.database().unwrap().clone();
                target.incarnation = Some("637839ab-45c7-4091-b729-94717b33d2e4".into());
                let request = ClickHouseRequestIdentity {
                    node: "node-a".into(),
                    database: target.database.clone(),
                    query_id: "failed-insert".into(),
                    started_us: 1735732800000000,
                    ended_us: 1735732802000000,
                };
                selection_of(Box::new(ClickHouseInvestigation {
                    target,
                    request,
                    mentioned: None,
                    earlier_request: None,
                    table: None,
                }))
            }
            RecipeKind::CurrentRequestWork => saved.diagnostic_focus().unwrap().activity_selection().unwrap(),
        };
        let request = CollectionRequest { subject, selection, budget: descriptor.budget.clone() };
        assert_eq!(descriptors.iter().filter(|recipe| recipe.accepts(&request)).count(), 1, "{}", descriptor.id);
        assert!(descriptor.accepts(&request), "{}", descriptor.id);
        // A request without a branch of its own would quietly read the operational tables.
        let opened = match capture::selection(&request) {
            CaptureSelection::Operational(None) => RecipeKind::Operational,
            CaptureSelection::Operational(Some(focus)) => {
                assert_eq!(selection_of(focus), request.selection);
                RecipeKind::RecordedExecution
            }
            CaptureSelection::Activity(None) => RecipeKind::Activity,
            CaptureSelection::Activity(Some(_)) => RecipeKind::CurrentRequestWork,
            CaptureSelection::Node(_) => RecipeKind::NodeHealth,
        };
        assert_eq!(opened, declared.kind, "{}", descriptor.id);
        let source = provider.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
        assert_eq!(source.query_count(), 0, "{}", descriptor.id);
    }
}

fn disposable_server() -> ConnectionSpec {
    ConnectionSpec {
        engine: Some(engine_ids::CLICKHOUSE),
        host: "127.0.0.1".into(),
        port: Some(env::var("CULPRIT_TEST_CLICKHOUSE_PORT").unwrap().parse().unwrap()),
        user: Some("source_reader".into()),
        database: Some("orders".into()),
        password: Some(env::var("CULPRIT_TEST_CLICKHOUSE_PASSWORD").unwrap().into()),
        auth: culprit_model::AuthKind::PASSWORD,
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    }
}

#[tokio::test]
#[ignore = "dev/smoke-clickhouse-source.py supplies a disposable HTTP endpoint"]
async fn disposable_http_source() {
    let roster = culprit_portable_roster::builtin_roster();
    let spec = disposable_server();
    // Losing workload visibility still leaves independently authorized catalog evidence.
    let restricted_spec = ConnectionSpec { user: Some("catalog_reader".into()), ..spec.copy_with_credentials() };
    let restricted = open(&restricted_spec).unwrap();
    let catalog_only = restricted
        .acquire("restricted", &SnapshotOptions::default())
        .await
        .and_then(|input| input.compose(restricted.engine(), &culprit_portable_roster::builtin_roster()))
        .unwrap();
    assert!(catalog_only.tables.iter().any(|t| t.name == "events"), "{:?}", catalog_only.notes);
    assert!(catalog_only.workload.is_none(), "{:?}", catalog_only.workload.as_ref().map(|w| w.query_count));
    assert_eq!(
        catalog_only.source_outcome("workload").unwrap().state,
        culprit_model::coverage::SourceState::Unavailable
    );
    assert!(catalog_only.server.missing.iter().any(|entry| entry.capability == Capability::TerminalQueryLog));
    assert!(!catalog_only.server.missing.iter().any(|entry| entry.capability == Capability::QueryLog));
    assert_eq!(restricted.source_shutdown(), SourceShutdown::Quiescent);
    let provider = open(&spec).unwrap();
    assert_eq!(provider.probe().await.unwrap().database, "orders");
    let snapshot = provider
        .acquire("test", &SnapshotOptions::default())
        .await
        .and_then(|input| input.compose(provider.engine(), &culprit_portable_roster::builtin_roster()))
        .unwrap();
    verify_sampled_plans(&provider, &restricted, &snapshot).await;
    assert!(snapshot.server.has(Capability::TerminalQueryLog));
    assert!(!snapshot.server.has(Capability::QueryLog));
    assert_eq!(snapshot.workload.as_ref().unwrap().kind(), Some(WorkloadKind::TerminalQueryLog));
    assert!(
        snapshot
            .workload
            .as_ref()
            .is_some_and(|w| w.queries.iter().any(|q| q.executions == 2.0 && q.text.contains("SELECT sum(n)"))),
        "{:?}",
        snapshot.notes
    );
    assert!(
        crate::clickhouse::snapshot::observations(&snapshot)
            .any(|f| matches!(f,ClickHouseObservation::Failure(row) if row.exception_name=="TOO_MANY_PARTS")),
        "{:?}",
        snapshot.notes
    );
    let report = culprit_core::analysis::Pipeline::builtin()
        .run_admitted(snapshot.clone(), &roster, roster.require(&engine_ids::CLICKHOUSE).unwrap())
        .unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.check == "clickhouse-health" && finding.summary.contains("TOO_MANY_PARTS"))
    );
    assert!(
        snapshot.workload.as_ref().and_then(|w| w.timeline.as_ref()).is_some_and(|t| !t.is_empty()),
        "missing timeline: {:?}",
        snapshot.notes
    );
    if let Some(path) = env::var_os("CULPRIT_TEST_CLICKHOUSE_SNAPSHOT") {
        let shared = culprit_core::redact::redact_snapshot_in(
            &culprit_core::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap(),
        )
        .unwrap();
        std::fs::write(path, serde_json::to_string_pretty(&shared).unwrap() + "\n").unwrap();
    }
    for incident in [
        ClickHouseIncident::PartsLimit,
        ClickHouseIncident::MaterializedViewFailure,
        ClickHouseIncident::QueryLimit,
        ClickHouseIncident::MutationFailure,
        ClickHouseIncident::AsyncInsertFailure,
        ClickHouseIncident::ExternalAggregation,
        ClickHouseIncident::ExternalJoin,
        ClickHouseIncident::ExternalSort,
    ] {
        let is_expected =
            incident != ClickHouseIncident::ExternalJoin || release_has("CULPRIT_TEST_CLICKHOUSE_JOIN_SPILLS");
        let is_seen =
            crate::clickhouse::snapshot::observations(&snapshot).any(|point| point.incident() == Some(incident));
        assert_eq!(is_seen, is_expected, "{incident:?}");
    }
    let workload = snapshot.workload.as_ref().unwrap();
    let period = culprit_model::changes::Period {
        start: workload.window_start.clone().unwrap(),
        end: workload.window_end.clone().unwrap(),
    };
    let comparison = provider.period_stats(&period, &period, None).await.unwrap().unwrap();
    assert_eq!(comparison.baseline_total, comparison.recent_total);
    assert_eq!(comparison.baseline_total.executions, Some(workload.total_executions));
    assert!(snapshot.tables.iter().any(|t| t.name == "events" && t.rows == Some(3.0)));
    assert!(snapshot.columns.iter().any(|c| c.table == "events" && c.name == "n"));
    let result = provider.run("SELECT n FROM events ORDER BY n", 2).await.unwrap();
    assert_eq!(result.rows.len(), 2);
    assert!(result.truncated);
    assert!(provider.run("DROP TABLE orders.events", 1).await.is_err());
    verify_interrupted_read(&spec).await;
    let statement = "SELECT n FROM events ORDER BY n DESC";
    let unlimited = provider.explain(statement, ExplainMode::Estimated).await.unwrap();
    assert_eq!(unlimited.engine, engine_ids::CLICKHOUSE);
    assert!(!unlimited.nodes().iter().any(|node| node.op == "Limit"));
    let pruning = provider.explain("SELECT sum(n) FROM events WHERE n < 2", ExplainMode::Estimated).await.unwrap();
    assert!(pruning.nodes().iter().any(|node| node.props.keys().any(|key| key.ends_with("Granules"))));
    let limited = provider.explain(&format!("{statement} LIMIT 1"), ExplainMode::Estimated).await.unwrap();
    assert!(limited.nodes().iter().any(|node| node.op == "Limit"));
    assert!(provider.live().await.unwrap().sessions.iter().all(|s| !s.id.starts_with("culprit-")));
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: Default::default(),
    };
    let baseline = recipes::telemetry_recipes().remove(0);
    let RecipeAdmission::BuiltinSafety(policy) = baseline.admission else { panic!() };
    assert!(recipes::verify_builtin_safety(&policy).unwrap());
    let request = CollectionRequest { budget: baseline.budget.clone(), ..request };
    let active = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let flag = active.clone();
    let admission =
        SourceProfileAdmission::for_builtin(digest(b"route"), *policy, None, request.budget.clone(), move || {
            flag.load(std::sync::atomic::Ordering::Acquire)
        })
        .unwrap();
    let mut source =
        provider.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission }).unwrap();
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    assert_eq!(
        diagnostic_original_source_kind(&description),
        Some(DiagnosticSourceKind::Engine(EngineConditionSource::Clickhouse(ClickhouseConditionFamily::Operational)))
    );
    let mut cursor = None;
    let mut failures = 0;
    let mut saw_redacted_sample = false;
    let mut spill_request = None;
    let mut saved = Vec::new();
    loop {
        match source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap() {
            CollectionRead::Page { records, next_cursor } => {
                for record in records {
                    if let TelemetryRecord::Operational(culprit_core::Observation {
                        body:
                            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
                                culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(point),
                            )),
                        ..
                    }) = &record
                        && let ClickHouseObservation::QueryFamily(family) = point.as_ref()
                        && let DefinitionPayload::Available { text, .. } = &family.sample
                        && text.contains("countIf")
                    {
                        assert!(!text.contains("fixture-private-value"));
                        assert!(family.population.executions >= family.executions);
                        saw_redacted_sample = true;
                    }
                    if matches!(&record,TelemetryRecord::Operational(culprit_core::Observation { body:culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(fact))), .. }) if matches!(fact.as_ref(),ClickHouseObservation::Failure(row) if row.exception_code==252))
                    {
                        assert!(matches!(
                            DiagnosticOriginalCondition::from_record(&description, &record),
                            Some(DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(
                                ClickhouseCondition::Recorded(ClickHouseOriginalCondition {
                                    incident: ClickHouseIncident::PartsLimit,
                                    ..
                                })
                            )))
                        ));
                    }
                    if let Some(ClickHouseObservation::ExecutionPressure(pressure)) = observed(&record)
                        && pressure.request.query_id == "observed-aggregation-spill"
                        && pressure.event == ClickHousePressureEvent::ExternalAggregationCompressedBytes
                    {
                        let condition = DiagnosticOriginalCondition::from_record(&description, &record).unwrap();
                        assert_eq!(
                            condition.recorded_execution_selector(),
                            Some(RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution))
                        );
                        spill_request = Some(pressure.request.clone());
                    }
                    if matches!(record,TelemetryRecord::Operational(culprit_core::Observation { body:culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(ref fact))), .. }) if matches!(fact.as_ref(),ClickHouseObservation::Failure(_)))
                    {
                        failures += 1;
                    }
                    saved.push(record);
                }
                cursor = next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
            other => panic!("unexpected page {other:?}"),
        }
    }
    assert!(failures > 0);
    assert!(saw_redacted_sample);
    assert!(matches!(source.finish().await.unwrap(), SourceCompletion::Verified | SourceCompletion::Snapshot { .. }));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    saved_texts::verify_saved_texts(&provider, &snapshot, &request, &saved).await;
    let pressure_focus = ClickHouseInvestigation {
        target: snapshot.identity.clone().unwrap(),
        request: spill_request.expect("scheduled baseline must retain the spill execution"),
        mentioned: None,
        earlier_request: None,
        table: None,
    };
    let mut focused = provider
        .telemetry_source(TelemetryRequest::Ordinary(&CollectionRequest {
            selection: selection_of(Box::new(pressure_focus.clone())),
            ..request.clone()
        }))
        .unwrap();
    focused.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        focused.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("expected native execution evidence")
    };
    assert!(records.iter().filter_map(observed).any(|point| matches!(point,
        ClickHouseObservation::Execution(row) if row.focus == pressure_focus.request
            && row.profile.get("ExternalAggregationCompressedBytes").is_some_and(|bytes| *bytes >= 64 << 20))));
    focused.finish().await.unwrap();
    assert_eq!(focused.close().await, SourceShutdown::Quiescent);
    let mut retired =
        provider.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission }).unwrap();
    active.store(false, std::sync::atomic::Ordering::Release);
    assert!(provider.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission }).is_err());
    assert!(retired.describe().await.is_err());
    assert_eq!(retired.close().await, SourceShutdown::Quiescent);
    let (position, _) = snapshot.queries().iter().enumerate().find(|(_, q)| q.text.contains("SELECT sum(n)")).unwrap();
    let checked = snapshot.checked_pair().unwrap();
    let resources = own_costs(&checked, position);
    assert_eq!(resources.latency_samples, 2);
    let sample = &resources.examples[0];
    // As if the query had got slower since an earlier run. The log has no such run, so it has no plan of it either.
    let [started_us, ended_us] = [2_000, 1_000].map(|us| sample.focus.started_us - us);
    let earlier = ClickHouseRequestIdentity { started_us, ended_us, ..sample.focus.clone() };
    let selection = selection_of(Box::new(ClickHouseInvestigation {
        target: snapshot.identity.clone().unwrap(),
        request: sample.focus.clone(),
        mentioned: None,
        earlier_request: Some(earlier),
        table: None,
    }));
    let mut reader = provider
        .telemetry_source(TelemetryRequest::Ordinary(&CollectionRequest { selection, ..request.clone() }))
        .unwrap();
    let described = reader.describe().await.unwrap();
    // A server whose log has no column for plans refuses the statement, and that's no failure.
    let sources = &described.observation.snapshot().unwrap().sources;
    let plans = sources.iter().find(|source| source.source == PlanComparison::READ.source.name).unwrap();
    assert_eq!((plans.state, &plans.error_code), (culprit_model::coverage::SourceState::Partial, &None));
    let CollectionRead::Page { records, .. } =
        reader.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    let seen: Vec<_> = records.iter().map(observed).collect();
    let [Some(ClickHouseObservation::Execution(run))] = seen[..] else { panic!("{records:?}") };
    // Both say who ran it, and only the question about this one run has its text.
    let mut asked = run.clone();
    assert!(asked.client.is_some() && asked.statement.take().is_some());
    assert_eq!(asked, *sample);
    reader.finish().await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let failure = crate::clickhouse::snapshot::observations(&snapshot)
        .find_map(|f| match f {
            ClickHouseObservation::Failure(row) if row.exception_code == 252 => Some(row),
            _ => None,
        })
        .unwrap();
    let focus = ClickHouseInvestigation {
        target: snapshot.identity.clone().unwrap(),
        request: failure.request(),
        mentioned: None,
        earlier_request: None,
        table: Some("events".into()),
    };
    let request = CollectionRequest { selection: selection_of(Box::new(focus)), ..request };
    let recipe = recipes::telemetry_recipes().remove(1);
    let request = CollectionRequest { budget: request.budget.intersection(&recipe.budget), ..request };
    let admission_scope = RecipeCostScope::RecordedExecution(description.diagnostic_scope().unwrap());
    let RecipeAdmission::BuiltinSafety(policy) = recipe.admission else { panic!() };
    let profile = SourceProfileAdmission::for_builtin(
        digest(b"native-followup"),
        *policy,
        Some(admission_scope),
        request.budget.clone(),
        || true,
    )
    .unwrap();
    let mut focused =
        provider.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &profile }).unwrap();
    let detail = focused.describe().await.unwrap();
    assert!(detail.matches_request(&request).is_ok());
    let CollectionRead::Page { records, .. } =
        focused.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    assert!(records.iter().any(|r| matches!(r,TelemetryRecord::Operational(row) if matches!(&row.body,culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(o))) if matches!(o.as_ref(),ClickHouseObservation::Execution(_))))));
    assert!(records.iter().any(|r| matches!(r,TelemetryRecord::Operational(row) if matches!(&row.body,culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(o))) if matches!(o.as_ref(),ClickHouseObservation::PartEvent(_))))));
    assert!(focused.finish().await.is_ok());
    assert_eq!(focused.close().await, SourceShutdown::Quiescent);

    // A caller with the previous five-query ceiling still gets its original execution and table history.
    let mut request = request;
    request.budget.max_queries = 5;
    let mut focused = provider.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let description = focused.describe().await.unwrap();
    let sources = &description.observation.snapshot().unwrap().sources;
    assert!(
        sources
            .iter()
            .any(|row| row.source == "system.query_metric_log" && row.stopped == Some(CollectionStop::QueryLimit))
    );
    assert!(sources.iter().any(|row| row.source == "system.part_log" && row.records > 0));
    assert!(matches!(
        focused.read_page(TelemetryStream::OperationalSamples, None).await.unwrap(),
        CollectionRead::Page { .. }
    ));
    assert_eq!(focused.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(focused.query_count(), 5);
    assert_eq!(focused.close().await, SourceShutdown::Quiescent);
}

/// The smoke test says it of each thing that not every release has.
fn release_has(thing: &str) -> bool {
    match std::env::var(thing).as_deref() {
        Ok("0") => false,
        Ok("1") => true,
        _ => panic!("the smoke test must say whether this release has it: {thing}"),
    }
}

async fn verify_sampled_plans(provider: &ClickHouseBinding, restricted: &ClickHouseBinding, snapshot: &Snapshot) {
    let expected = release_has("CULPRIT_TEST_CLICKHOUSE_LOGGED_PLANS");
    let target = snapshot.identity.as_ref().unwrap();
    let queries = snapshot.queries();
    let (position, query) =
        queries.iter().enumerate().find(|(_, q)| q.executions == 2.0 && q.text.contains("SELECT sum(n)")).unwrap();
    let checked = snapshot.checked_pair().unwrap();
    let resources = own_costs(&checked, position);
    let plan = provider.sampled_execution_plan(target, query).await.unwrap();
    assert_eq!(plan.is_some(), expected);
    if let Some(plan) = plan {
        assert_eq!(plan.kind, culprit_model::plan::PlanKind::Actual);
        assert!(plan.nodes().iter().any(|node| node.act_rows.is_some_and(|n| n > 0.)));
        let period = plan.facts().recorded_execution.as_ref().unwrap();
        let examples = &resources.examples;
        assert!(examples.iter().any(|e| {
            let at = |micros| {
                chrono::DateTime::from_timestamp_micros(micros)
                    .unwrap()
                    .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
            };
            period.start == at(e.focus.started_us) && period.end == at(e.focus.ended_us)
        }));
    }
    let (position, unlogged) = queries
        .iter()
        .enumerate()
        .find(|(_, q)| q.text.contains("countIf") && q.text.contains("fixture-private-value"))
        .unwrap();
    let _unlogged_resources = own_costs(&checked, position);
    assert!(provider.sampled_execution_plan(target, unlogged).await.unwrap().is_none());
    assert!(restricted.sampled_execution_plan(target, query).await.unwrap().is_none());
    assert_eq!(restricted.source_shutdown(), SourceShutdown::Quiescent);
}

/// Dropping the caller stops its statement on the server long before its limit, and no other one. The smoke test then
/// reads in the server's log how they ended.
async fn verify_interrupted_read(spec: &ConnectionSpec) {
    use std::time::Duration;
    async fn until_running(watching: &ClickHouseBinding, expected: u64) {
        let count = "SELECT count() FROM system.processes \
                     WHERE query LIKE '%system.numbers%' AND query NOT LIKE '%system.processes%'";
        let expected = [[serde_json::json!(expected)]];
        tokio::time::timeout(Duration::from_secs(5), async {
            while watching.run(count, 1).await.unwrap().rows != expected {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("never saw {expected:?} endless statements"));
    }
    let (interrupted, watching) = (open(spec).unwrap(), open(spec).unwrap());
    let leave = async {
        let endless = interrupted.run("SELECT sum(cityHash64(number)) FROM system.numbers", 1);
        tokio::select! {
            result = endless => panic!("it can't end by itself: {result:?}"),
            () = until_running(&watching, 1) => {}
        }
        until_running(&watching, 0).await;
    };
    let ((), kept) = tokio::join!(leave, interrupted.run("SELECT sleep(3)", 1));
    assert_eq!(kept.unwrap().rows, [[serde_json::json!(0)]]);
    // Nobody waited for the proof, so only a new provider may ask again.
    assert_eq!(interrupted.source_shutdown(), SourceShutdown::Unconfirmed);
    assert!(interrupted.probe().await.is_err());
    assert!(open(spec).unwrap().probe().await.is_ok());
}

#[test]
fn statement_observer_preserves_settlement_and_abandonment() {
    use culprit_protocol::provider_observation::ProviderSetupAccounting;
    use culprit_protocol::provider_observation::{ProviderReadKind, ProviderReaderDisposition};

    let observation =
        ProviderReadObservation::begin("0123456789abcdef0123456789abcdef".into(), ProviderReadKind::Probe).unwrap();
    let observer = culprit_clickhouse_host::observe(&observation.context()).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::CLICKHOUSE]).unwrap();
    let owner = roster.require(&engine_ids::CLICKHOUSE).unwrap();
    observer.statement_started(owner)(SourceShutdown::Quiescent);
    drop(observer.statement_started(owner));
    let result = observation.finish(Ok(()));
    let readers = &result.acquisition().unwrap().readers;
    assert_eq!(readers.len(), 2);
    for reader in readers {
        assert_eq!(reader.engine, engine_ids::CLICKHOUSE);
        assert_eq!(reader.queries, Some(1));
        assert_eq!(reader.setup_accounting, ProviderSetupAccounting::NotApplicable);
    }
    assert_eq!(readers[0].disposition, ProviderReaderDisposition::Quiescent);
    assert_eq!(readers[1].disposition, ProviderReaderDisposition::Abandoned);
}

#[test]
fn native_plan_binding_requires_the_driver_owner() {
    let samples: serde_json::Value =
        serde_json::from_str(include_str!("../../../../../fixtures/plan-samples.json")).unwrap();
    let sample = samples
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| group["plans"].as_array().unwrap())
        .find(|plan| plan["engine"] == "clickhouse")
        .unwrap();
    let measured: Plan = serde_json::from_value(sample.clone()).unwrap();
    let (portable, native) = measured.into_parts();
    let native = native.map(|facts| match facts {
        AnyNativePlan::ClickHouse(facts) => *facts,
        _ => panic!("expected the ClickHouse plan companion"),
    });
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::CLICKHOUSE, engine_ids::SQLITE]).unwrap();
    let foreign = roster.require(&engine_ids::SQLITE).unwrap();
    assert!(bind_plan(foreign, portable.clone(), native.clone()).is_err());
    let owner = roster.require(&engine_ids::CLICKHOUSE).unwrap();
    let bound = bind_plan(owner, portable, native).unwrap();
    assert_eq!(bound.engine_id(), &engine_ids::CLICKHOUSE);
    assert!(bound.insights.is_some());
    assert!(bound.view.is_some());
}

#[test]
fn archive_sources_match_provider_coverage() {
    let owner = culprit_portable_roster::builtin_roster().require(&engine_ids::CLICKHOUSE).unwrap();
    let declared: BTreeSet<_> = culprit_core::own_policies(&owner.id()).sources.archive.iter().copied().collect();
    use culprit_model::coverage::sources::{COLUMNS, FILE_LATENCY, TABLES, WORKLOAD};
    let mut expected = BTreeSet::from([TABLES, COLUMNS, WORKLOAD, FILE_LATENCY]);
    assert!(
        expected
            .iter()
            .all(|name| culprit_clickhouse_host::native::sources::ALL.iter().any(|entry| entry.name == *name))
    );
    expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
    assert_eq!(declared, expected);
}
