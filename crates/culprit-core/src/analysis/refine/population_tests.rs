use super::{Finding, RefineFixture, Snapshot, SubjectKind, query_quiet, query_stopped, support};
use culprit_checks::refine::{RefinePolicy, lifecycle};
use culprit_model::WorkloadKind;
use culprit_model::{
    check_evidence::CheckEvidence,
    coverage::{SourceOutcome, SourceState},
    i18n::Message,
    identity::NativeIdentity,
    workload::{RuntimePopulation, RuntimePopulationCatalog, RuntimePopulationMembership},
};

fn snapshot() -> Snapshot {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let workload = snapshot.workload.as_mut().unwrap();
    workload.kind = Some(WorkloadKind::IntervalHistory);
    workload.window_start = Some("2026-10-08T00:00:00Z".into());
    workload.window_end = Some("2026-10-11T12:00:00Z".into());
    workload.window_hours = Some(84.0);
    workload.timeline = None;
    workload.queries.truncate(1);
    let query = &mut workload.queries[0];
    query.executions = 1000.0;
    query.first_seen = workload.window_start.clone();
    query.last_seen = Some("2026-10-09T08:00:00Z".into());
    query.trend = None;
    let identity = NativeIdentity::new("7");
    workload.population = Some(identity.clone());
    workload.population_catalog = Some(RuntimePopulationCatalog {
        source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
        membership: RuntimePopulationMembership::NativeCatalog,
        partitioned: true,
        requires_selection: false,
        populations: vec![RuntimePopulation { identity, label: Message::from("7") }],
    });
    snapshot.sources = vec![SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::read_sources::query_store::QUERY_STORE.id)
            .expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    }];
    snapshot
}

fn stopped_running(snapshot: &Snapshot, findings: &mut Vec<Finding>) {
    RefinePolicy::Lifecycle(lifecycle::Policy::Stopped).refine_fixture(snapshot, findings);
}

#[test]
fn observed_window_keeps_positive_runtime_but_cannot_mark_a_statement_quiet_or_stopped() {
    let native = snapshot();
    let query = &native.workload.as_ref().unwrap().queries[0];
    assert!(query_quiet(&native, query).is_some());
    assert!(query_stopped(&native, query).is_some(), "native-catalog control has the same 52-hour silence");
    let finding = || {
        let mut finding = support::finding(
            "heavy-query",
            &query.id,
            culprit_model::finding::Category::Queries,
            support::subject(SubjectKind::Query, &query.id),
        );
        finding.queries = vec![culprit_model::finding::QueryRef { id: query.id.clone(), plan_node: None, note: None }];
        finding
    };
    let mut native_findings = vec![finding()];
    stopped_running(&native, &mut native_findings);
    assert!(native_findings[0].inactive);

    let mut observed = native.clone();
    let workload = observed.workload.as_mut().unwrap();
    workload.population_catalog.as_mut().unwrap().membership = RuntimePopulationMembership::ObservedWindow {
        from: culprit_model::UtcInstant::parse(workload.window_start.as_deref().unwrap()).unwrap(),
        until: culprit_model::UtcInstant::parse(workload.window_end.as_deref().unwrap()).unwrap(),
    };
    let query = &observed.workload.as_ref().unwrap().queries[0];
    assert_eq!(query.executions, 1000.0);
    assert_eq!(query.total_time_ms, native.workload.as_ref().unwrap().queries[0].total_time_ms);
    assert!(query_quiet(&observed, query).is_none());
    assert!(query_stopped(&observed, query).is_none());
    let mut observed_findings = vec![finding()];
    stopped_running(&observed, &mut observed_findings);
    assert!(!observed_findings[0].inactive);
    assert!(observed_findings[0].caveats.is_empty(), "no unsupported silence wording survives");
    let evidence = {
        let snapshot: &crate::SnapshotDraft = &observed;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::evidence::assess_in(
            &[culprit_check_kit::evidence::requirements::Requirement::Query(
                culprit_check_kit::evidence::requirements::QueryMeasure::Work,
            )],
            snapshot,
            culprit_model::engine_access::EngineAccess::admitted(owner),
        )
    };
    assert!(matches!(evidence, CheckEvidence::Insufficient(_)));
}

#[test]
fn an_old_plan_cannot_mark_a_table_gone_without_a_complete_statement_population() {
    fn marked(snapshot: &Snapshot) -> bool {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let admitted = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        let plans = crate::analysis::plan_catalog::mark_snapshot_in(admitted).unwrap();
        plans[0]
            .as_ref()
            .unwrap()
            .nodes()
            .iter()
            .any(|node| node.facts().table_missing.as_deref() == Some("shop.customers"))
    }
    let mut snapshot = snapshot();
    snapshot.tables.retain(|table| table.schema != "shop" || table.name != "customers");
    assert!(marked(&snapshot));
    snapshot.sources[0].state = SourceState::Partial;
    snapshot.sources[0].reason = Some(culprit_model::LocalizedText::engine("missing workload rows"));
    assert!(!marked(&snapshot));
    snapshot.sources[0].state = SourceState::Collected;
    snapshot.sources[0].reason = None;
    snapshot.workload.as_mut().unwrap().queries[0].executions = 1.0;
    assert!(!marked(&snapshot));
}

#[test]
fn recorded_partial_source_also_withholds_silence_without_erasing_the_native_last_seen_point() {
    let mut snapshot = snapshot();
    let query = &snapshot.workload.as_ref().unwrap().queries[0];
    assert!(query_stopped(&snapshot, query).is_some());
    snapshot.sources[0].state = SourceState::Partial;
    snapshot.sources[0].reason = Some(culprit_model::LocalizedText::engine("native history read was incomplete"));
    let query = &snapshot.workload.as_ref().unwrap().queries[0];
    assert_eq!(query.last_seen.as_deref(), Some("2026-10-09T08:00:00Z"));
    assert!(query_quiet(&snapshot, query).is_none());
}
