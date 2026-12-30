//! Sharing validates the original typed roster before any masking or replacement key can make it look admissible.

use culprit_postgres_knowledge::timescale::jobs::evidence::{
    TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE,
    TimescaleContinuousAggregate, TimescaleJobLastRun, TimescaleJobProcedure, TimescaleJobProcedureOrigin,
    TimescaleJobRun, TimescaleJobRunVisibility, TimescaleJobRunWindow, TimescaleJobState, TimescaleJobStatistics,
    TimescaleJobTimestamp, TimescaleJobViewCapability, TimescaleJobViewKind, TimescaleJobViewState,
    TimescaleJobsMetadata, TimescaleJobsSnapshot, TimescaleRelationLabel, TimescaleReportedJobProcedure,
    TimescaleReportedJobState,
};

use crate::SnapshotDraft;
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
    time::SourceContinuity,
};
use culprit_protocol::SourcePartition;
fn redact_jobs(
    mut read: Box<TimescaleJobsSnapshot<crate::Observation>>,
) -> culprit_model::error::Result<Box<TimescaleJobsSnapshot<crate::Observation>>> {
    culprit_postgres_knowledge::redact::redact_scheduler_snapshot(&mut read, false)?;
    Ok(read)
}
use crate::telemetry::*;
use culprit_model::{
    MeasurementScope,
    coverage::{SourceOutcome, SourceState},
    error::ErrorDetail,
    identity::DatabaseIdentity,
};

const PRIVATE: &str = "JOBS-REDACTION-PRIVATE";
const FROM: &str = "2026-11-16T10:00:00.123456Z";
const UNTIL: &str = "2026-11-16T10:00:01.123456Z";

#[test]
fn a_shared_continuous_aggregate_names_its_view_and_its_owner() {
    let mut native = read();
    let relation = |name: &str| TimescaleRelationLabel { schema: "public".into(), name: format!("/{name}") };
    let point = TimescaleContinuousAggregate {
        position: 1,
        observed_at: FROM.into(),
        view: relation("JOBS-REDACTION-PRIVATE-view"),
        source_hypertable: TimescaleRelationLabel { schema: "public".into(), name: "safe_readings".into() },
        materialization_hypertable: relation("JOBS-REDACTION-PRIVATE-materialization"),
        owner: "JOBS-REDACTION-PRIVATE-owner".into(),
        materialized_only: false,
        compression_enabled: true,
        materialization: None,
        granular_refresh_enabled: None,
    };
    native.observations.push(crate::Observation::sample(
        TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleContinuousAggregate(Box::new(point)),
        )),
    ));
    native.sources[2] = StateSourceCoverage::collected(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE.into(), 1);
    assert!(native.is_valid());
    assert_eq!(redact_jobs(native.clone()).unwrap(), native);
}

fn procedure(name: &str) -> TimescaleJobProcedure {
    TimescaleJobProcedure { schema: "public".into(), name: format!("/JOBS-REDACTION-PRIVATE/{name}") }
}
fn metadata() -> TimescaleJobsMetadata {
    let views = [
        TimescaleJobViewKind::Jobs,
        TimescaleJobViewKind::Statistics,
        TimescaleJobViewKind::History,
        TimescaleJobViewKind::Errors,
        TimescaleJobViewKind::ContinuousAggregates,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, kind)| TimescaleJobViewCapability {
        kind,
        state: TimescaleJobViewState::Available,
        identity: Some(
            NativeIdentity::new((18000 + index).to_string())
                .qualified("extension_oid", "17000")
                .qualified("view", kind.native_name())
                .qualified("columns", digest(kind.native_name().as_bytes())),
        ),
    })
    .collect();
    TimescaleJobsMetadata {
        extension: Some(NativeIdentity::new("17000").qualified("database_oid", "16384").qualified("version", "2.31.0")),
        views,
        run_view: Some(TimescaleJobViewKind::History),
        run_visibility: TimescaleJobRunVisibility::JobOwners,
        successful_runs_logged: Some(false),
        database_writable: Some(true),
        run_window: TimescaleJobRunWindow { from: "2026-11-15T10:00:00.123456Z".into(), until: FROM.into() },
    }
}
fn read() -> Box<TimescaleJobsSnapshot<crate::Observation>> {
    let state = TimescaleJobState {
        position: 1,
        observed_at: FROM.into(),
        job_id: "1000".into(),
        procedure: procedure("current-procedure"),
        owner: "JOBS-REDACTION-PRIVATE-owner".into(),
        runs_shown: true,
        scheduled: true,
        schedule_interval: "1 mon".into(),
        max_runtime: "01:00:00".into(),
        max_retries: "-1".into(),
        retry_period: "00:05:00".into(),
        fixed_schedule: Some(true),
        configuration_check: Some(procedure("configuration-check")),
        initial_start: Some(TimescaleJobTimestamp::NegativeInfinity),
        next_start: Some(TimescaleJobTimestamp::PositiveInfinity),
        hypertable: Some(procedure("associated-object")),
        statistics: Some(TimescaleJobStatistics {
            reported_job_state: Some(TimescaleReportedJobState::Running),
            last_run_status: Some(TimescaleJobLastRun::Failed),
            last_run_started_at: None,
            last_successful_finish: None,
            last_run_finished_at: None,
            last_run_duration: Some("00:00:01.000001".into()),
            next_start: None,
            total_runs: Some("9007199254740993".into()),
            total_successes: Some("0".into()),
            total_failures: Some("1".into()),
        }),
    };
    let run = TimescaleJobRun {
        position: 1,
        observed_at: UNTIL.into(),
        native_run_id: Some("9007199254740994".into()),
        job_id: "1000".into(),
        procedure: Some(TimescaleReportedJobProcedure {
            label: procedure("reported-run-label"),
            origin: TimescaleJobProcedureOrigin::StoredOrCurrent,
        }),
        process_id: Some("73".into()),
        started_at: "2026-11-16T09:00:00.000001Z".into(),
        finished_at: Some("2026-11-16T09:00:01.000002Z".into()),
        succeeded: Some(false),
        sql_state: Some("53200".into()),
    };
    let rows = vec![
        crate::Observation::sample(
            TIMESCALE_JOBS_SOURCE,
            state.key().unwrap(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(Box::new(state)),
            )),
        ),
        crate::Observation::sample(
            TIMESCALE_JOB_RUNS_SOURCE,
            run.key().unwrap(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobRun(Box::new(run)),
            )),
        ),
    ];
    let source = CollectionDescription {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "public-jobs-db",
            "JOBS-REDACTION-PRIVATE-host.invalid",
            5432,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal { member: None, epoch: Some("run-of-the-server".into()) },
        source: TIMESCALE_JOBS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Jobs,
                observed_from: FROM.into(),
                observed_until: UNTIL.into(),
                records: rows.len() as u32,
                sources: vec![
                    StateSourceCoverage::collected(TIMESCALE_JOBS_SOURCE.into(), 1),
                    StateSourceCoverage::observed(TIMESCALE_JOB_RUNS_SOURCE.into(), 1, false),
                    StateSourceCoverage::observed(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE.into(), 0, true),
                ],
            },
            crate::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobsScope {
                metadata: Box::new(metadata()),
            }),
        ),
    };
    use crate::facts::EngineFact;
    use culprit_postgres_knowledge::facts::PostgresFact;
    let EngineFact::Postgres(PostgresFact::TimescaleJobs { snapshot, read_complete: true }) =
        EngineFact::jobs_from_source(&source, rows, true).unwrap()
    else {
        panic!("complete Timescale inventory")
    };
    assert!(snapshot.is_valid(), "fixture must be authentic typed state and run evidence");
    snapshot
}
fn snapshot(read: Box<TimescaleJobsSnapshot<crate::Observation>>) -> SnapshotDraft {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/postgres-demo.json")))
            .unwrap();
    culprit_postgres_knowledge::facts::scan::set_timescale_jobs(&mut snapshot, Some((read, false))).unwrap();
    snapshot
        .sources
        .retain(|source| source.source != TIMESCALE_JOBS_SOURCE && source.source != TIMESCALE_JOB_RUNS_SOURCE);
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(TIMESCALE_JOBS_SOURCE).expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: Some(culprit_model::LocalizedText::engine("JOBS-REDACTION-PRIVATE-prior-source-detail")),
    });
    snapshot
}
fn assert_unavailable(snapshot: &SnapshotDraft) -> SourceOutcome {
    assert!(
        culprit_postgres_knowledge::facts::scan::timescale_jobs(snapshot).is_none(),
        "invalid original rows must be withheld, not repaired or partially published"
    );
    let markers = snapshot.sources.iter().filter(|source| source.source == TIMESCALE_JOBS_SOURCE).collect::<Vec<_>>();
    assert_eq!(markers.len(), 1, "one explicit source gap replaces prior native success");
    let marker = markers[0];
    assert_eq!(marker.state, SourceState::Unavailable);
    assert_eq!(
        marker.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned(),
        Some(culprit_model::message!("view.jobs.invalid"))
    );
    assert_eq!(
        snapshot
            .notes
            .iter()
            .filter(|note| note.collector == TIMESCALE_JOBS_SOURCE
                && note.message.source().cloned() == Some(culprit_model::message!("view.jobs.invalid")))
            .count(),
        1
    );
    assert!(!serde_json::to_string(snapshot).unwrap().contains(PRIVATE));
    marker.clone()
}
fn assert_rejected_before_masking(original: Box<TimescaleJobsSnapshot<crate::Observation>>) {
    let roster = culprit_portable_roster::builtin_roster();
    assert!(!original.is_valid_read(false));
    assert_eq!(
        redact_jobs(original.clone()).unwrap_err().detail,
        Some(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
    );
    let snapshot = snapshot(original);
    let before = serde_json::to_value(&snapshot).unwrap();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let marker = assert_unavailable(&shared);
    let shared_again = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap();
    assert_eq!(assert_unavailable(&shared_again), marker, "repeated sharing keeps the same explicit native gap");
    assert_eq!(serde_json::to_value(&snapshot).unwrap(), before, "sharing never rewrites the original native carrier");
}

#[test]
fn a_shared_job_keeps_its_names_its_state_and_its_runs() {
    let original = read();
    let shared = redact_jobs(original.clone()).unwrap();
    assert_eq!(shared, original);
    assert_eq!(redact_jobs(shared.clone()).unwrap(), shared);
}

#[test]
fn malformed_original_owner_or_contradictory_native_key_cannot_be_repaired_by_masking() {
    let mut missing_owner = read();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(state),
    )) = &mut missing_owner.observations[0].body
    else {
        panic!()
    };
    state.owner.clear();
    assert_rejected_before_masking(missing_owner);
    let mut wrong_key = read();
    wrong_key.observations[0].key = digest(b"contradictory-original-key");
    assert_rejected_before_masking(wrong_key);
}

#[test]
fn a_valid_foreign_fact_with_private_identity_and_properties_is_withheld_as_an_explicit_gap() {
    let mut original = read();
    let foreign = crate::Observation::from_counters(
        TIMESCALE_JOBS_SOURCE,
        NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new("JOBS-REDACTION-PRIVATE-foreign-identity")
                .qualified("endpoint", "JOBS-REDACTION-PRIVATE-foreign-host"),
            scope: MeasurementScope::Database,
            counters: vec![NativeCounterSample::gauge(
                "count",
                7,
                CounterUnit::Count,
                MeasurementScope::Database,
                "foreign-native-object",
                "count",
            )],
            properties: [(
                "endpoint".into(),
                "tcp://JOBS-REDACTION-PRIVATE-user:JOBS-REDACTION-PRIVATE-password@foreign.invalid:5432".into(),
            )]
            .into(),
        },
    )
    .unwrap();
    assert!(foreign.is_valid(), "the foreign fact is independently valid, but not admitted job evidence");
    original.observations[0] = foreign;
    assert_rejected_before_masking(original);
}

#[test]
fn genuine_partial_state_and_run_rosters_keep_original_counts_without_becoming_complete() {
    let mut original = read();
    original.sources[1].records += 1;
    assert!(original.is_valid_read(false) && !original.is_valid());
    let shared = redact_jobs(original.clone()).unwrap();
    assert!(shared.is_valid_read(false) && !shared.is_valid());
    assert_eq!(shared.sources, original.sources);
    assert_eq!(shared.observations.len(), original.observations.len());
    assert_eq!(redact_jobs(shared.clone()).unwrap(), shared);
}

#[test]
fn a_shared_job_shows_an_unknown_state_and_hides_a_password_in_it() {
    let roster = culprit_portable_roster::builtin_roster();
    let credential = "postgres://reader:JOBS-REDACTION-PRIVATE@private-host.invalid/jobs";
    let path = "/srv/tenants/JOBS-REDACTION-PRIVATE/job-status";
    let mut original = read();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(point),
    )) = &mut original.observations[0].body
    else {
        panic!()
    };
    let statistics = point.statistics.as_mut().unwrap();
    statistics.reported_job_state = Some(TimescaleReportedJobState::Unknown { native: credential.into() });
    statistics.last_run_status = Some(TimescaleJobLastRun::Unknown { native: path.into() });
    let original_statistics = statistics.clone();
    assert!(original.is_valid(), "unknown native status values are valid retained context");
    let before = serde_json::to_value(&original).unwrap();
    let shared = redact_jobs(original.clone()).unwrap();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
        culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(point),
    )) = &shared.observations[0].body
    else {
        panic!()
    };
    let statistics = point.statistics.as_ref().unwrap();
    let Some(TimescaleReportedJobState::Unknown { native: state }) = &statistics.reported_job_state else {
        panic!("redaction must preserve unknown scheduler classification")
    };
    let Some(TimescaleJobLastRun::Unknown { native: status }) = &statistics.last_run_status else {
        panic!("redaction must preserve unknown last-run classification")
    };
    assert_eq!(state, "postgres://reader:…@private-host.invalid/jobs");
    assert_eq!(status, path);
    let mut expected_statistics = original_statistics;
    expected_statistics.reported_job_state = statistics.reported_job_state.clone();
    assert_eq!(statistics, &expected_statistics, "all other native statistics stay unchanged");
    assert!(shared.is_valid());
    assert_eq!(shared.metadata, original.metadata);
    assert_eq!(shared.sources, original.sources);
    assert_eq!(shared.context.observed_from, original.context.observed_from);
    assert_eq!(shared.context.observed_until, original.context.observed_until);
    let text = serde_json::to_string(&shared).unwrap();
    assert!(!text.contains(credential));
    assert_eq!(redact_jobs(shared.clone()).unwrap(), shared);
    assert_eq!(serde_json::to_value(&original).unwrap(), before, "sharing never rewrites native input");

    let shared_snapshot =
        crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot(original))).unwrap();
    let text = serde_json::to_string(&shared_snapshot).unwrap();
    assert!(!text.contains(credential));
    assert_eq!(
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared_snapshot)).unwrap()
        )
        .unwrap(),
        serde_json::to_value(shared_snapshot).unwrap()
    );
}

#[test]
fn invalid_unknown_status_text_is_rejected_before_masking_could_make_it_valid() {
    for reported_state in [true, false] {
        for native in [String::new(), "x".repeat(129)] {
            let mut original = read();
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(point),
            )) = &mut original.observations[0].body
            else {
                panic!()
            };
            let statistics = point.statistics.as_mut().unwrap();
            if reported_state {
                statistics.reported_job_state = Some(TimescaleReportedJobState::Unknown { native });
            } else {
                statistics.last_run_status = Some(TimescaleJobLastRun::Unknown { native });
            }
            assert_rejected_before_masking(original);
        }
    }
}
