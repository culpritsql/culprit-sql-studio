use super::fixture::Fixture;
use crate::capture_fixtures::jobs::JobsCase;
use crate::capture_fixtures::jobs::assert_jobs_capture;
use crate::capture_fixtures::jobs::jobs_evidence;
use crate::capture_fixtures::jobs::jobs_evidence_cases;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::SectionStatus;
use culprit_model::coverage::SourceState;
use culprit_protocol::TelemetryStream;
use culprit_protocol::declared_reads::ReadRow;
use culprit_workspace::collected_resources;
const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];
#[tokio::test]
async fn original_job_capabilities_outcomes_counts_and_receipts_reuse_the_same_pure_view_without_recovery() {
    for (source, records) in jobs_evidence_cases()
        .into_iter()
        .chain(crate::capture_fixtures::mssql_agent_jobs::mssql_agent_jobs_evidence_cases())
        .chain(crate::capture_fixtures::mysql_events::mysql_events_evidence_cases())
    {
        let engine = source.target.engine();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        let rows = records
            .iter()
            .map(|record| {
                let TelemetryRecord::Operational(row) = record else { panic!() };
                row.clone()
            })
            .collect();
        let snapshot = culprit_core::facts::EngineFact::jobs_from_source(&source, rows, true).unwrap();
        let expected = culprit_core::analysis::jobs::explain(
            &snapshot,
            culprit_model::engine_access::EngineAccess::admitted(roster.require(&source.target.engine()).unwrap()),
            &roster,
        )
        .unwrap();
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(FAMILY).await;
        assert_jobs_capture(&capture, &source, &records);
        let analysis = collected_resources::jobs_in(&capture, &roster).unwrap();
        assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
        let section = &analysis.section;
        assert_eq!(section.header.provenance.engine, engine);
        assert_eq!(section.header.provenance.database.as_ref(), source.target.database());
        assert_eq!(section.header.provenance.scan_id, None);
        assert_eq!(section.header.provenance.taken_at.as_str(), analysis.report.context.observed_until);
        assert_eq!(section.rows.len(), analysis.report.entries.len());
        for (row, native) in section.rows.iter().zip(&analysis.report.entries) {
            assert_eq!(row.entry, native.row.entry);
            assert_eq!(row.source, native.row.source);
            assert_eq!(row.observation_key, native.row.observation_key);
            assert_eq!(row.occurred_at, native.row.occurred_at);
            assert_eq!(row.state, native.row.state);
            assert!(row.metrics.iter().all(|metric| native.row.metrics.contains(metric)));
        }
        let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
        let expected = excluded.require(&engine).unwrap_err();
        let refused = collected_resources::jobs_in(&capture, &excluded).unwrap_err();
        assert_eq!((refused.code, refused.hint), (expected.code, expected.hint));
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.context.records.len(), records.len());
        assert_eq!(analysis.report.native_rows as usize, records.len());
        assert!(analysis.report.read_complete);
        assert_eq!(fixture.recovery_object_reads(), opened);
        assert_eq!(capture.metrics().recovery_objects, 0);
        for entry in &analysis.report.entries {
            assert!(records.iter().any(|record|matches!(record,TelemetryRecord::Operational(row) if row.source==entry.row.source.as_str()&&row.key==entry.row.observation_key)));
        }
    }
}
#[tokio::test]
async fn missing_archive_rows_do_not_become_healthy_empty_history_and_original_native_counts_survive() {
    let (source, records) = jobs_evidence(JobsCase::Failed);
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let opened = fixture.recovery_object_reads();
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(FAMILY).await;
    let analysis = collected_resources::jobs_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
    assert!(!analysis.report.read_complete);
    assert_eq!(analysis.context.source, source);
    assert_eq!(analysis.report.native_rows as usize, records.len());
    assert_eq!(analysis.report.observed_rows as usize, records.len() - 1);
    assert_eq!(analysis.section.header.status, SectionStatus::Partial);
    assert_eq!(analysis.section.header.observed_rows, Some(records.len() as u32 - 1));
    assert!(analysis.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    assert!(analysis.report.sources.iter().all(|source| source.state == SourceState::Partial));
    fixture.unpublish();
    let capture = fixture.read_families(FAMILY).await;
    let analysis = collected_resources::jobs_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
    assert!(!analysis.report.read_complete);
    assert_eq!(analysis.report.observed_rows, 0);
    assert_eq!(analysis.report.native_rows as usize, records.len());
    assert!(analysis.report.entries.is_empty());
    assert!(analysis.section.rows.is_empty());
    assert_eq!(
        (analysis.section.header.status, analysis.section.header.observed_rows),
        (SectionStatus::Partial, Some(0))
    );
    assert!(analysis.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::NotPublished));
    assert_eq!(fixture.recovery_object_reads(), opened);
}
#[tokio::test]
async fn retained_jobs_distinguish_denial_bounded_history_measured_empty_and_absent_extension() {
    use crate::capture_fixtures::mysql_events::{MysqlEventsCase, mysql_events_evidence};

    for (read, expected, rows) in [
        (jobs_evidence(JobsCase::Unavailable), SectionStatus::Unavailable, None),
        (jobs_evidence(JobsCase::Empty), SectionStatus::Partial, Some(0)),
        (mysql_events_evidence(MysqlEventsCase::Empty), SectionStatus::Empty, Some(0)),
        (jobs_evidence(JobsCase::ExtensionMissing), SectionStatus::NotApplicable, None),
    ] {
        let (source, records) = read;
        let roster = culprit_portable_roster::builtin_subset(&[source.target.engine()]).unwrap();
        assert!(records.is_empty());
        let fixture = Fixture::new(source, records).await;
        let capture = fixture.read_families(FAMILY).await;
        let analysis = collected_resources::jobs_in(&capture, &roster).unwrap();
        let section = analysis.section;
        assert_eq!((section.header.status, section.header.observed_rows), (expected, rows));
        assert!(section.rows.is_empty());
        if expected == SectionStatus::Unavailable {
            assert!(!section.header.unavailable_reasons.is_empty());
        }
    }
}
#[tokio::test]
async fn native_nulls_and_duplicate_job_ids_never_gain_worker_current_definition_or_aggregate_proof() {
    for case in [
        JobsCase::Unfinished,
        JobsCase::ErrorsOnly,
        JobsCase::DuplicateState,
        JobsCase::OwnerFilteredEmpty,
        JobsCase::Unavailable,
    ] {
        let (source, records) = jobs_evidence(case);
        let fixture = Fixture::new(source, records.clone()).await;
        let capture = fixture.read_families(FAMILY).await;
        let analysis = collected_resources::jobs_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
        if matches!(case, JobsCase::Unfinished | JobsCase::ErrorsOnly) {
            assert!(analysis.report.entries.iter().all(|entry| entry.row.entry.title.text()
                == culprit_model::t!("view.jobs.run.unverified_title", job = "1000")));
            assert!(
                analysis
                    .report
                    .entries
                    .iter()
                    .flat_map(|entry| &entry.row.metrics)
                    .all(|metric| !metric.is("view.jobs.metric.owner") && !metric.is("view.jobs.metric.procedure"))
            );
        }
        if matches!(case, JobsCase::DuplicateState) {
            assert_eq!(analysis.report.entries.len(), 2);
            let text = serde_json::to_string(&analysis.report).unwrap();
            assert!(text.contains("9007199254740993"));
            assert!(
                analysis.report.entries.iter().any(|entry| entry
                    .row
                    .metrics
                    .iter()
                    .any(|metric| metric.text.as_deref() == Some("9")))
            );
        }
        let wrong = fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
        assert!(collected_resources::jobs_in(&wrong, &culprit_portable_roster::builtin_roster()).is_err());
    }
}

mod mssql_agent;

#[tokio::test]
async fn current_validation_function_survives_authenticated_readback_without_attaching_to_run_history() {
    for case in [JobsCase::Failed, JobsCase::Running, JobsCase::Limited] {
        let (source, records) = jobs_evidence(case);
        let original = records.clone();
        let fixture = Fixture::new(source.clone(), records).await;
        let capture = fixture.read_families(FAMILY).await;
        assert_jobs_capture(&capture, &source, &original);
        let analysis = collected_resources::jobs_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.context.records.len(), original.len());
        let current = analysis
            .report
            .entries
            .iter()
            .find(|entry| entry.kind == culprit_model::reports::jobs::JobEntryKind::State)
            .unwrap();
        assert!(current.row.metrics.iter().any(|metric| metric.is("view.jobs.metric.configuration_check")
            && metric.text.as_deref() == Some("current_schema.current_configuration_check")));
        for run in analysis
            .report
            .entries
            .iter()
            .filter(|entry| entry.kind == culprit_model::reports::jobs::JobEntryKind::RetainedRun)
        {
            assert!(run.row.metrics.iter().all(|metric| !metric.is("view.jobs.metric.configuration_check")));
            assert!(
                !run.row
                    .entry
                    .explanation
                    .text()
                    .contains(&culprit_model::t!("view.jobs.configuration_check.recorded"))
            );
        }
        let state = analysis
            .context
            .records
            .iter()
            .find_map(|record| match &record.row.record {
                TelemetryRecord::Operational(culprit_core::Observation {
                    body:
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                            culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(point),
                        )),
                    ..
                }) => Some(point),
                _ => None,
            })
            .unwrap();
        assert_eq!(state.configuration_check.as_ref().unwrap().name, "current_configuration_check");
        if matches!(case, JobsCase::Limited) {
            assert!(analysis.report.sources.iter().all(|source| source.state == SourceState::Partial));
        }
    }
}

#[tokio::test]
async fn scheduled_events_preserve_original_unknown_results_and_body_gaps_and_a_shared_scan_keeps_them() {
    use crate::capture_fixtures::mysql_events::MysqlEventsCase;
    use crate::capture_fixtures::mysql_events::mysql_events_evidence;
    let (source, records) = mysql_events_evidence(MysqlEventsCase::Disabled);
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let opened = fixture.recovery_object_reads();
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(FAMILY).await;
    let analysis = collected_resources::jobs_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
    assert_eq!(analysis.report.native_rows, 1);
    assert_eq!(analysis.report.observed_rows, 0);
    assert!(!analysis.report.read_complete);
    assert_eq!(analysis.report.sources[0].state, SourceState::Partial);
    assert_eq!(fixture.recovery_object_reads(), opened);
    assert_eq!(capture.metrics().recovery_objects, 0);
    let mut report: Box<culprit_core::Report> = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mysql-demo.report.json"
    )))
    .unwrap();
    let mut rows = records
        .into_iter()
        .map(|row| {
            let TelemetryRecord::Operational(row) = row else { unreachable!() };
            row
        })
        .collect::<Vec<_>>();
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
        culprit_mysql_knowledge::facts::MysqlFact::MysqlScheduledEvent(point),
    )) = &mut rows[0].body
    else {
        unreachable!()
    };
    point.name = "private-event-catalog-canary".into();
    rows[0].key = point.key().unwrap();
    report
        .snapshot
        .set_jobs_fact(Some(culprit_core::facts::EngineFact::jobs_from_source(&source, rows, true).unwrap()))
        .unwrap();
    let shared = {
        let snapshot = &report.snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let admitted = culprit_core::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        culprit_core::redact::redact_snapshot_in(&admitted).unwrap()
    };
    assert_eq!(
        serde_json::to_value(shared.jobs_fact().unwrap().unwrap()).unwrap(),
        serde_json::to_value(report.snapshot.jobs_fact().unwrap().unwrap()).unwrap()
    );
    assert!(serde_json::to_string(&shared).unwrap().contains("private-event-catalog-canary"));
}
