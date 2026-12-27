use super::{
    SourceState, StateSourceCoverage, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TimescaleJobViewState,
    TimescaleJobsSnapshot, explain_native, input, t,
};
use culprit_model::reports::jobs::JobEntryKind;
use culprit_postgres_knowledge::timescale::jobs::evidence::{TimescaleContinuousAggregate, TimescaleRelationLabel};
fn configured() -> TimescaleJobsSnapshot<crate::Observation> {
    let mut read = input();
    let relation = |schema: &str, name: &str| TimescaleRelationLabel { schema: schema.into(), name: name.into() };
    let point = TimescaleContinuousAggregate {
        position: 1,
        observed_at: read.context.observed_from.clone(),
        view: relation("schema.with.dot", "hourly\" readings<script>"),
        source_hypertable: relation("public", "raw readings"),
        materialization_hypertable: relation("_timescaledb_internal", "_materialized_hypertable_2"),
        owner: "current-aggregate-owner".into(),
        materialized_only: false,
        compression_enabled: true,
        materialization: None,
        granular_refresh_enabled: None,
    };
    read.observations.push(crate::Observation::sample(
        TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleContinuousAggregate(Box::new(point)),
        )),
    ));
    read.sources[2] = StateSourceCoverage::collected(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE.into(), 1);
    assert!(read.is_valid());
    read
}
#[test]
fn scheduler_title_replay_uses_the_captured_population_even_when_configuration_rows_are_omitted() {
    use crate::{ReportSection, SectionSet, SharedDetail, analysis::jobs, facts::EngineFact};
    use culprit_model::{engine_access::EngineAccess, message};
    use culprit_postgres_knowledge::facts::PostgresFact;

    let read = configured();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&read.context.target.engine()).unwrap();
    let fact = EngineFact::Postgres(PostgresFact::TimescaleJobs { snapshot: Box::new(read), read_complete: true });
    let report = jobs::explain_bounded(&fact, 1, EngineAccess::admitted(owner), &roster).unwrap();
    assert!(report.entries_limited);
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].kind, JobEntryKind::RetainedRun);
    let mut section = jobs::retained_section(owner, &report).unwrap();
    let origin = section.header.provenance.clone();
    assert_eq!(section.header.title.source(), Some(&message!("view.jobs.continuous_aggregates.report_title")));
    let mut restored = SectionSet::default();
    let history = SharedDetail::JobHistory(Box::new(report.clone())).bind(origin.clone()).unwrap();
    for original in [ReportSection::Jobs(Box::new(section.clone())), history] {
        let wire = serde_json::to_value(original).unwrap();
        restored.insert(serde_json::from_value(wire).unwrap()).unwrap();
    }
    section.header.title = message!("view.jobs.title").into();
    assert!(SectionSet::default().insert(ReportSection::Jobs(Box::new(section))).is_err());
    let mut forged = report;
    forged.title = message!("view.mysql_events.title").into();
    assert!(SharedDetail::JobHistory(Box::new(forged)).bind(origin).is_err());
}

#[test]
fn current_configuration_has_no_job_binding_and_does_not_attach_to_the_retained_failure() {
    let read = configured();
    let original = read.clone();
    let report = explain_native(&read, true).unwrap();
    let entry = report.entries.iter().find(|entry| entry.kind == JobEntryKind::ContinuousAggregate).unwrap();
    assert!(entry.row.job_id.is_none());
    assert_eq!(entry.row.source.as_str(), TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE);
    assert_eq!(entry.row.observation_key, read.observations[1].key);
    assert_eq!(
        entry.row.entry.title.text(),
        t!("view.jobs.continuous_aggregates.title", name = "\"schema.with.dot\".\"hourly\"\" readings<script>\"")
    );
    assert!(entry.row.metrics.iter().any(|metric| metric.is("view.jobs.continuous_aggregates.source")
        && metric.text.as_deref() == Some("public.\"raw readings\"")));
    assert!(!entry.row.metrics.iter().any(|metric| metric.is("view.jobs.continuous_aggregates.granular")));
    let run = report.entries.iter().find(|entry| entry.kind == JobEntryKind::RetainedRun).unwrap();
    assert!(run.row.metrics.iter().all(|metric| !metric.is("view.jobs.continuous_aggregates.source")
        && !metric.is("view.jobs.continuous_aggregates.materialization")));
    assert!(report.limitations.iter().any(|line| line == &t!("view.jobs.continuous_aggregates.limit")));
    assert_eq!((report.native_rows, report.observed_rows), (2, 2));
    assert_eq!(read, original);
}
#[test]
fn missing_configured_rows_remain_a_read_gap_without_an_empty_catalog_or_refresh_verdict() {
    let mut read = configured();
    read.observations.pop();
    let report = explain_native(&read, false).unwrap();
    assert_eq!((report.native_rows, report.observed_rows), (2, 1));
    assert!(report.entries.iter().all(|entry| entry.kind != JobEntryKind::ContinuousAggregate));
    assert!(
        report
            .sources
            .iter()
            .any(|source| source.source == TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE
                && source.state == SourceState::Partial)
    );
    assert!(report.limitations.iter().any(|line| line == &t!("view.jobs.limit.read")));
    assert!(explain_native(&read, true).is_err());
}
#[test]
fn native_boolean_modes_are_localized_and_denied_catalogs_cannot_borrow_positive_points() {
    let mut read = configured();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::TimescaleContinuousAggregate(point),
    )) = &mut read.observations[1].body
    else {
        panic!()
    };
    point.materialized_only = true;
    point.granular_refresh_enabled = Some(false);
    let report = explain_native(&read, true).unwrap();
    let entry = report.entries.iter().find(|entry| entry.kind == JobEntryKind::ContinuousAggregate).unwrap();
    assert!(entry.row.metrics.iter().any(|metric| metric.is("view.jobs.continuous_aggregates.query_mode")
        && metric.text.as_deref() == Some(t!("view.jobs.continuous_aggregates.mode", materialized = "true").as_str())));
    assert!(entry.row.metrics.iter().any(|metric| metric.is("view.jobs.continuous_aggregates.granular")
        && metric.text.as_deref() == Some(t!("view.jobs.continuous_aggregates.boolean", value = "false").as_str())));
    read.metadata.views[4].state = TimescaleJobViewState::PermissionDenied;
    assert!(explain_native(&read, true).is_err());
}
