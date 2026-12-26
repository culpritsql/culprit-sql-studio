use super::source_id;
use crate::SnapshotDraft as Snapshot;
use culprit_check_kit::evidence::requirements::workload_absence_problem;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::{
    WorkloadKind,
    i18n::Message,
    identity::NativeIdentity,
    workload::{RuntimePopulation, RuntimePopulationCatalog, RuntimePopulationMembership},
};

fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap()
}

fn observed(snapshot: &mut Snapshot) {
    let workload = snapshot.workload.as_mut().unwrap();
    let identity = NativeIdentity::new("7");
    workload.population = Some(identity.clone());
    workload.population_catalog = Some(RuntimePopulationCatalog {
        source: workload.evidence_source().into(),
        membership: RuntimePopulationMembership::ObservedWindow {
            from: culprit_model::UtcInstant::parse(workload.window_start.as_deref().unwrap()).unwrap(),
            until: culprit_model::UtcInstant::parse(workload.window_end.as_deref().unwrap()).unwrap(),
        },
        partitioned: true,
        requires_selection: false,
        populations: vec![RuntimePopulation { identity, label: Message::from("7") }],
    });
}

#[test]
fn workload_semantics_choose_the_coverage_source_without_reading_the_display_name() {
    let mut snapshot = snapshot();
    let workload = snapshot.workload.as_mut().unwrap();
    workload.source = "unrelated private display source".into();
    for (kind, source) in [
        (Some(WorkloadKind::IntervalHistory), culprit_mssql::read_sources::query_store::QUERY_STORE.id),
        (Some(WorkloadKind::PlanCache), culprit_mssql::read_sources::query_store::PLAN_CACHE.id),
        (Some(WorkloadKind::QueryLog), source_id::QUERY_LOG),
        (Some(WorkloadKind::StatementStats), culprit_model::coverage::sources::WORKLOAD),
        (Some(WorkloadKind::PerformanceSchema), culprit_model::coverage::sources::WORKLOAD),
        (Some(WorkloadKind::SlowLog), culprit_model::coverage::sources::WORKLOAD),
        (None, culprit_model::coverage::sources::WORKLOAD),
    ] {
        workload.kind = kind;
        assert_eq!(workload.evidence_source(), source);
    }
}

#[test]
fn recorded_failure_and_incomplete_membership_withhold_absence_without_inventing_a_missing_source_failure() {
    let mut snapshot = snapshot();
    snapshot.sources.clear();
    assert!(workload_absence_problem(&snapshot).is_none(), "a missing outcome keeps its existing policy");
    observed(&mut snapshot);
    assert!(workload_absence_problem(&snapshot).is_some(), "explicit observed membership is not complete history");
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::read_sources::query_store::QUERY_STORE.id)
            .expect("a valid source identifier"),
        state: SourceState::Unavailable,
        reason: Some(culprit_model::LocalizedText::engine("original native permission refusal")),
    });
    assert_eq!(workload_absence_problem(&snapshot).as_deref(), Some("original native permission refusal"));
    snapshot.sources.clear();
    snapshot.workload.as_mut().unwrap().population_catalog.as_mut().unwrap().membership =
        RuntimePopulationMembership::NativeCatalog;
    assert!(workload_absence_problem(&snapshot).is_none());
}

#[test]
fn independent_cache_workload_does_not_borrow_an_unrelated_observed_catalog_gap() {
    let mut snapshot = snapshot();
    observed(&mut snapshot);
    snapshot.runtime_populations = snapshot.workload.as_mut().unwrap().population_catalog.take();
    let workload = snapshot.workload.as_mut().unwrap();
    workload.population = None;
    workload.kind = Some(WorkloadKind::PlanCache);
    snapshot.sources = vec![SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::read_sources::query_store::QUERY_STORE.id)
            .expect("a valid source identifier"),
        state: SourceState::Partial,
        reason: Some(culprit_model::LocalizedText::engine("different source membership is incomplete")),
    }];
    assert!(workload_absence_problem(&snapshot).is_none());
}
