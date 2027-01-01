use super::{CollectionDescription, CollectionRequest, Result, SourceObservation};
use crate::telemetry::{CollectionSelection, SnapshotCaptureHeader, SnapshotDataset};
use crate::telemetry::{
    DIAGNOSTIC_CONTROLLER_VERSION, DIAGNOSTICS_SOURCE, DiagnosticCaptureDescription, PagedSnapshotDescription,
    SourceReadExecutionScope, SourceReadQuestion, StateSnapshotDescription,
};
use culprit_model::CaptureIdentity;
use culprit_model::identity::DatabaseIdentity;
use culprit_model::plan::digest;
use culprit_model::{CaptureRevision, SourceContinuity, StateSourceCoverage, TelemetryInterval};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_protocol::connection_control::CollectorConnectionDescription;
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, EventHistoryDescription, QueryHistoryDescription,
    QueryHistoryPopulationBinding, SourcePartition,
};
use culprit_protocol::{
    CollectionStop, CollectionSubject, CollectionTarget, DiagnosticCaptureRef, SampleHistoryDescription,
};
use std::collections::BTreeSet;

const FROM: &str = "2020-01-01T00:00:00Z";
const UNTIL: &str = "2020-01-01T01:00:00Z";

fn source(observation: SourceObservation) -> CollectionDescription {
    CollectionDescription {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "shop",
            "fixture.invalid",
            5432,
            None,
        )
        .into(),
        partition: SourcePartition::Target,
        source: "fixture".into(),
        continuity: SourceContinuity::Unverified,
        observation,
    }
}

fn request(selection: CollectionSelection) -> CollectionRequest {
    CollectionRequest { subject: CollectionSubject::Database, selection, budget: Default::default() }
}

#[test]
fn request_refusals_distinguish_source_snapshot_and_history_rules() {
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Settings,
        observed_from: FROM.into(),
        observed_until: UNTIL.into(),
        records: 2,
        sources: vec![StateSourceCoverage::collected("settings".into(), 2)],
    };
    let observed = source(SourceObservation::plain_snapshot(snapshot.clone()));
    let settings = request(CollectionSelection::plain_snapshot(SnapshotDataset::Settings));
    let other_dataset = request(CollectionSelection::plain_snapshot(SnapshotDataset::Operational));
    let mut bounded = settings.clone();
    bounded.budget.max_snapshot_rows = 1;
    let malformed = source(SourceObservation::plain_snapshot(StateSnapshotDescription { records: 3, ..snapshot }));
    let paged = source(SourceObservation::PagedSnapshot {
        snapshot: PagedSnapshotDescription {
            dataset: SnapshotDataset::Settings,
            observed_from: FROM.into(),
            sources: vec!["settings".into()],
        },
        header: None,
        scope: None,
    });
    let mut broken_paged = paged.clone();
    let SourceObservation::PagedSnapshot { snapshot, .. } = &mut broken_paged.observation else { unreachable!() };
    snapshot.observed_from.clear();
    let history = source(SourceObservation::QueryHistory(QueryHistoryDescription {
        interval: TelemetryInterval { native_id: "interval".into(), from: FROM.into(), until: UNTIL.into() },
        recording: culprit_protocol::IntervalRecording::Throughout,
        query_ids: culprit_protocol::QueryIdGeneration::InTarget,
        acquisition_owner: None,
        population_binding: QueryHistoryPopulationBinding::Unknown,
        population_catalog: None,
        waits: None,
        unlisted: vec![],
        dimensions: Default::default(),
        native_properties: Default::default(),
    }));
    let query_history = request(CollectionSelection::QueryHistory { from: FROM.into(), until: UNTIL.into() });
    let deadlocks =
        request(CollectionSelection::DeadlockHistory { from: FROM.into(), until: UNTIL.into(), after: None });
    let different_window =
        request(CollectionSelection::QueryHistory { from: FROM.into(), until: "2020-01-01T02:00:00Z".into() });
    let mut bad_interval = history.clone();
    let SourceObservation::QueryHistory(header) = &mut bad_interval.observation else { unreachable!() };
    header.interval.native_id.clear();

    assert!(observed.matches_request(&settings).is_ok());
    assert!(history.matches_request(&query_history).is_ok());
    let mut seen = BTreeSet::new();
    for (result, expected) in [
        (
            malformed.observation.matches_completed_snapshot(SnapshotDataset::Operational, &other_dataset.budget),
            "telemetry.request.snapshot_covers_request",
        ),
        (observed.matches_request(&other_dataset), "telemetry.request.snapshot_dataset_matches"),
        (observed.matches_request(&bounded), "telemetry.request.snapshot_row_limit"),
        (broken_paged.matches_request(&other_dataset), "telemetry.request.paged_snapshot_valid"),
        (paged.matches_request(&other_dataset), "telemetry.request.paged_snapshot_dataset_matches"),
        (history.matches_request(&settings), "telemetry.request.history_request_bounds"),
        (history.matches_request(&deadlocks), "telemetry.request.history_collection_matches"),
        (history.matches_request(&different_window), "telemetry.request.history_window_matches"),
        (bad_interval.matches_request(&different_window), "telemetry.request.query_history_valid"),
    ] {
        let error = result.unwrap_err();
        let rule = error.diagnostic().unwrap().locator_in_test().unwrap();
        assert_eq!(rule, expected);
        assert!(seen.insert(rule.to_owned()), "{rule}");
    }
}

#[test]
fn plain_activity_reports_earliest_refusal_and_admits_a_poll_that_says_it_was_cut_off() {
    let mut request = request(CollectionSelection::plain_activity());
    request.budget.max_snapshot_rows = 2;
    let snapshot = ActivitySnapshotDescription {
        epoch: Some("epoch".into()),
        database_writable: Some(true),
        observed_from: FROM.into(),
        observed_until: UNTIL.into(),
        at: FROM.into(),
        scope: culprit_model::MeasurementScope::Database,
        population: ActivityPopulation::UserSessionsCurrentRequestsAndBlockers,
        native_rows: 2,
        counted: Default::default(),
        observations: 2,
        coverage: StateSourceCoverage::collected("fixture".into(), 2),
    };
    let describe = |snapshot| source(SourceObservation::Activity { snapshot, header: None, scope: None });
    let too_many = ActivitySnapshotDescription {
        native_rows: 3,
        counted: Default::default(),
        observations: 3,
        coverage: StateSourceCoverage::collected("fixture".into(), 3),
        ..snapshot.clone()
    };
    let overflow = ActivitySnapshotDescription {
        native_rows: 3,
        coverage: StateSourceCoverage::observed("fixture".into(), 2, false),
        ..snapshot.clone()
    };
    let mut seen = BTreeSet::new();
    for (source, expected) in [
        (
            describe(ActivitySnapshotDescription { at: String::new(), ..too_many.clone() }),
            "telemetry.request.activity_snapshot_valid",
        ),
        (
            describe(ActivitySnapshotDescription {
                coverage: StateSourceCoverage::collected("other_source".into(), 3),
                ..too_many.clone()
            }),
            "telemetry.request.activity_coverage_source_matches",
        ),
        (describe(too_many), "telemetry.request.activity_observation_limit"),
        (describe(overflow.clone()), "telemetry.request.activity_native_row_limit"),
    ] {
        let error = source.matches_request(&request).unwrap_err();
        let rule = error.diagnostic().unwrap().locator_in_test().unwrap();
        assert_eq!(rule, expected);
        assert!(seen.insert(rule.to_owned()), "{rule}");
    }
    // The server can have one more row than the poll took, or any number that it counted.
    for native_rows in [3, 681] {
        let cut_off = |stopped| {
            let mut poll = ActivitySnapshotDescription { native_rows, ..overflow.clone() };
            poll.coverage.stopped = stopped;
            describe(poll).matches_request(&request)
        };
        assert!(cut_off(Some(CollectionStop::RowLimit)).is_ok(), "{native_rows}");
        for other in [None, Some(CollectionStop::TimedOut)] {
            let error = cut_off(other).unwrap_err();
            let rule = error.diagnostic().unwrap().locator_in_test();
            assert_eq!(rule, Some("telemetry.request.activity_native_row_limit"), "{native_rows}");
        }
    }
    assert!(describe(snapshot).matches_request(&request).is_ok());
}

#[test]
fn diagnostics_request_reports_parent_controller_step_and_budget_in_order() {
    let parent = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "original".into(),
            revision: Some(CaptureRevision {
                outbox_id: "outbox".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        manifest_sha256: digest(b"manifest").into(),
        source_scope_id: digest(b"scope"),
    };
    let description = DiagnosticCaptureDescription {
        refusals: Default::default(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        parent: parent.clone(),
        step_id: digest(b"step"),
        analyzed_at: culprit_model::UtcInstant::parse(UNTIL).unwrap(),
        records: 0,
        checkpoint_records: 2,
        scope_bindings: Default::default(),
    };
    let mut source = source(SourceObservation::Diagnostics(description.clone()));
    source.source = DIAGNOSTICS_SOURCE.into();
    let mut requested = request(CollectionSelection::Diagnostics {
        parent,
        controller_version: description.controller_version,
        step_id: description.step_id.clone(),
    });
    assert!(source.matches_request(&requested).is_ok());
    let CollectionSelection::Diagnostics { parent, controller_version, step_id } = &mut requested.selection else {
        unreachable!()
    };
    parent.manifest_sha256 = digest(b"foreign manifest").into();
    *controller_version += 1;
    *step_id = digest(b"foreign step");
    requested.budget.max_snapshot_rows = 1;

    let mut seen = BTreeSet::new();
    for name in [
        "telemetry.request.diagnostics_parent_matches",
        "telemetry.request.diagnostics_controller_matches",
        "telemetry.request.diagnostics_step_matches",
        "telemetry.request.diagnostics_row_limit",
    ] {
        let error = source.matches_request(&requested).unwrap_err();
        let rule = error.diagnostic().unwrap().locator_in_test().unwrap();
        assert_eq!(rule, name);
        assert!(seen.insert(rule.to_owned()), "{rule}");
        let CollectionSelection::Diagnostics { parent, controller_version, step_id } = &mut requested.selection else {
            unreachable!()
        };
        match name {
            "telemetry.request.diagnostics_parent_matches" => parent.clone_from(&description.parent),
            "telemetry.request.diagnostics_controller_matches" => *controller_version = description.controller_version,
            "telemetry.request.diagnostics_step_matches" => step_id.clone_from(&description.step_id),
            _ => requested.budget.max_snapshot_rows = 2,
        }
    }
    assert!(source.matches_request(&requested).is_ok());

    // Source partition validation rejects a malformed diagnostics header before dispatch.
    let mut invalid = description;
    invalid.checkpoint_records = 0;
    let CollectionSelection::Diagnostics { parent, controller_version, step_id } = &requested.selection else {
        unreachable!()
    };
    let error = invalid.matches_step(parent, *controller_version, step_id, &requested.budget).unwrap_err();
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("telemetry.request.diagnostics_description_valid"));
}

#[test]
fn history_matching_preserves_exact_instants_across_offsets_and_rejects_one_nanosecond_changes() {
    let source = source(SourceObservation::retained_samples(SampleHistoryDescription {
        from: "2020-01-01T01:00:00.000000001+01:00".into(),
        until: "2020-01-01T02:00:00.000000001+01:00".into(),
        observed_at: "2020-01-01T02:00:00.000000002+01:00".into(),
        available_from: None,
        available_until: None,
        expected_samples: 0,
        nominal_period_ms: None,
    }));
    let selection = |from: &str, until: &str| {
        request(CollectionSelection::ResourceHistory { from: from.into(), until: until.into() })
    };
    let start = "2020-01-01T00:00:00.000000001Z";
    let end = "2020-01-01T01:00:00.000000001Z";
    source.matches_request(&selection(start, end)).unwrap();
    for changed in [selection(FROM, end), selection(start, UNTIL)] {
        assert_rule(source.matches_request(&changed), "telemetry.request.history_window_matches");
    }
}

#[test]
fn history_reports_invalid_native_windows_and_retains_defensive_source_checks() {
    let events = EventHistoryDescription {
        from: FROM.into(),
        until: UNTIL.into(),
        observed_at: UNTIL.into(),
        retained_from: None,
        history_complete: false,
        read_until: None,
        next: None,
        unavailable_error: None,
    };
    let deadlock_request =
        request(CollectionSelection::DeadlockHistory { from: FROM.into(), until: UNTIL.into(), after: None });
    let event_source = source(SourceObservation::EventHistory { history: events.clone(), scope: None });
    assert!(event_source.matches_request(&deadlock_request).is_ok());
    // The server can have another clock, so only the beginning says whether something is missing.
    let on_another_clock = |from: &str, until: &str| {
        let history = EventHistoryDescription { from: from.into(), until: until.into(), ..events.clone() };
        source(SourceObservation::EventHistory { history, scope: None }).matches_request(&deadlock_request)
    };
    on_another_clock("2019-12-31T22:59:50Z", "2019-12-31T23:59:50Z").unwrap();
    let later = "2020-01-01T00:00:00.000000002Z";
    assert_rule(on_another_clock(later, UNTIL), "telemetry.request.event_window_begins_in_time");
    let bad_events = source(SourceObservation::EventHistory {
        history: EventHistoryDescription { observed_at: FROM.into(), ..events },
        scope: None,
    });

    let samples = SampleHistoryDescription {
        from: FROM.into(),
        until: UNTIL.into(),
        observed_at: UNTIL.into(),
        available_from: None,
        available_until: None,
        expected_samples: 0,
        nominal_period_ms: None,
    };
    let resource_request = request(CollectionSelection::ResourceHistory { from: FROM.into(), until: UNTIL.into() });
    let sample_source = source(SourceObservation::retained_samples(samples.clone()));
    assert!(sample_source.matches_request(&resource_request).is_ok());
    let bad_samples =
        source(SourceObservation::retained_samples(SampleHistoryDescription { observed_at: FROM.into(), ..samples }));
    let mut unnamed = sample_source.clone();
    unnamed.source.clear();
    let mut target_missing_database = sample_source;
    let CollectionTarget::Database(target) = &mut target_missing_database.target else { unreachable!() };
    target.database.clear();

    let mut seen = BTreeSet::new();
    for (result, expected) in [
        (bad_events.matches_request(&deadlock_request), "telemetry.request.deadlock_history_valid"),
        (bad_samples.matches_request(&resource_request), "telemetry.request.retained_resource_history_valid"),
        (
            SourceObservation::matches_history_request(&unnamed, &resource_request),
            "telemetry.request.history_source_named",
        ),
        (
            SourceObservation::matches_history_request(&target_missing_database, &resource_request),
            "telemetry.request.history_target_valid",
        ),
    ] {
        let error = result.unwrap_err();
        let rule = error.diagnostic().unwrap().locator_in_test().unwrap();
        assert_eq!(rule, expected);
        assert!(seen.insert(rule.to_owned()), "{rule}");
    }
}

fn assert_rule(result: Result<()>, expected: &str) {
    let error = result.unwrap_err();
    assert_eq!(error.diagnostic().and_then(|diagnostic| diagnostic.locator_in_test()), Some(expected));
}

#[test]
fn source_read_snapshot_defenses_identify_the_qualified_shape_and_binding() {
    let (completed, request) = crate::telemetry::source_read::tests::snapshot_request_fixture();
    let CollectionSelection::SourceRead { focus, .. } = &request.selection else { unreachable!() };
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } =
        &completed.observation
    else {
        unreachable!()
    };
    assert!(completed.matches_request(&request).is_ok());
    let mut wrong_completed = completed.clone();
    let SourceObservation::Snapshot { snapshot: broken, .. } = &mut wrong_completed.observation else { unreachable!() };
    broken.observed_until.clear();
    assert_rule(
        SourceObservation::matches_source_read_request(&wrong_completed, &request),
        "telemetry.request.completed_snapshot_read_covers_request",
    );

    let mut paged = completed.clone();
    paged.observation = SourceObservation::paged_source_read(
        PagedSnapshotDescription {
            dataset: snapshot.dataset,
            observed_from: snapshot.observed_from.clone(),
            sources: snapshot.sources.iter().map(|source| source.source.clone()).collect(),
        },
        focus.question,
        header.focus_key.clone(),
        header.execution.clone(),
    );
    assert!(paged.matches_request(&request).is_ok());
    let mut wrong_page = paged.clone();
    let SourceObservation::PagedSnapshot { snapshot, .. } = &mut wrong_page.observation else { unreachable!() };
    snapshot.dataset = SnapshotDataset::Settings;
    assert_rule(
        SourceObservation::matches_source_read_request(&wrong_page, &request),
        "telemetry.request.snapshot_read_dataset_matches",
    );
    let SourceObservation::PagedSnapshot { snapshot, .. } = &mut wrong_page.observation else { unreachable!() };
    snapshot.sources.clear();
    assert_rule(
        SourceObservation::matches_source_read_request(&wrong_page, &request),
        "telemetry.request.paged_snapshot_read_valid",
    );

    // The question is about one database, and the answer to it can't come from the whole server.
    let mut server = *header.execution.clone();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &server.partition else { unreachable!() };
    server.target = CollectionTarget::Shared(member.clone());
    server.database_writable = None;
    let of_server = SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation);
    let mut wrong_execution = request.clone();
    let CollectionSelection::SourceRead { execution, .. } = &mut wrong_execution.selection else { unreachable!() };
    **execution = SourceReadExecutionScope::from_context(of_server, &server).unwrap();
    assert_rule(
        SourceObservation::matches_source_read_request(&completed, &wrong_execution),
        "telemetry.request.snapshot_read_execution_question_matches",
    );
    paged.partition = header.execution.partition.clone();
    assert_rule(
        SourceObservation::matches_source_read_request(&paged, &request),
        "telemetry.request.snapshot_read_target_partition",
    );
}

#[test]
fn activity_source_read_defenses_refuse_bad_scope_coverage_and_execution_question() {
    use crate::facts::EngineFact;
    use culprit_postgres_knowledge::facts::PostgresFact;

    let (completed, request) = crate::telemetry::source_read::tests::snapshot_request_fixture();
    let CollectionSelection::SourceRead { execution, .. } = &request.selection else { unreachable!() };
    let header = completed.observation.source_read_header().unwrap();
    let (mut activity, _, _) = crate::telemetry::blocking::tests::fixture(true);
    let snapshot = activity.observation.activity().unwrap().clone();
    let unsupported_scope = EngineFact::Postgres(PostgresFact::ReadableSecondaryRecoveryScope);
    activity.observation = SourceObservation::activity_source_read(
        snapshot,
        header.focus_key.clone(),
        header.execution.clone(),
        unsupported_scope,
    );
    assert_rule(
        SourceObservation::validate_activity_read_source(&activity),
        "telemetry.request.activity_read_source_valid",
    );
    assert_rule(
        activity.observation.validate_activity_read_coverage(),
        "telemetry.request.activity_read_covers_request",
    );
    assert_rule(
        execution.validate_activity_read_question(SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext)),
        "telemetry.request.activity_read_execution_question_matches",
    );
}

#[test]
fn focused_blocking_defenses_check_coverage_source_and_subject_in_order() {
    let (source, result, _) = crate::telemetry::blocking::tests::fixture(true);
    let request = request(CollectionSelection::focused_blocking(Box::new(result.focus.clone())));
    let mut switched = request.clone();
    let CollectionSelection::Activity { focus: Some(other), .. } = &mut switched.selection else { unreachable!() };
    other.parent.payload_sha256 = digest(b"another original participant").into();
    assert_rule(
        SourceObservation::matches_focused_blocking(&source, &switched),
        "telemetry.request.focused_blocking_focus_matches",
    );
    let mut malformed = source.clone();
    let SourceObservation::Activity { snapshot: broken, .. } = &mut malformed.observation else { unreachable!() };
    broken.at.clear();
    assert_rule(
        SourceObservation::matches_focused_blocking(&malformed, &request),
        "telemetry.request.focused_blocking_covers_request",
    );
    let mut wrong_source = source.clone();
    wrong_source.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "other", "fixture.invalid", 1433, None)
            .into();
    assert_rule(
        SourceObservation::matches_focused_blocking(&wrong_source, &request),
        "telemetry.request.focused_blocking_source_valid",
    );
    let mut wrong_subject = request;
    let SourcePartition::InstanceLocal { member: Some(resource), .. } = &source.partition else { unreachable!() };
    wrong_subject.subject = CollectionSubject::Shared { resource: resource.clone() };
    assert_rule(
        SourceObservation::matches_focused_blocking(&source, &wrong_subject),
        "telemetry.request.focused_blocking_subject",
    );
}

#[test]
fn focused_snapshot_defenses_check_coverage_source_subject_and_target() {
    let (source, request) = crate::telemetry::current_request_work::tests::focused_snapshot_request_fixture();
    let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::FocusedRequest { result }), .. } =
        &source.observation
    else {
        unreachable!()
    };
    let focus = result.focus.as_deref().unwrap();
    assert!(source.matches_request(&request).is_ok());
    let mut switched = request.clone();
    let mut other = focus.clone();
    other.parent.payload_sha256 = digest(b"another original participant").into();
    switched.selection = CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, other);
    assert_rule(source.matches_request(&switched), "telemetry.request.focused_snapshot_focus_matches");

    let mut malformed = source.clone();
    let SourceObservation::Snapshot { snapshot: broken, .. } = &mut malformed.observation else { unreachable!() };
    broken.observed_until.clear();
    assert_rule(
        SourceObservation::matches_focused_snapshot(&malformed, &request),
        "telemetry.request.focused_snapshot_covers_request",
    );
    let mut wrong_source = source.clone();
    wrong_source.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MYSQL, "other", "fixture.invalid", 3306, None)
            .into();
    assert_rule(
        SourceObservation::matches_focused_snapshot(&wrong_source, &request),
        "telemetry.request.focused_snapshot_source_valid",
    );
    assert_rule(focus.validate_snapshot_target(&wrong_source), "telemetry.request.focused_snapshot_target_matches");
    let mut wrong_subject = request;
    let SourcePartition::InstanceLocal { member: Some(resource), .. } = &source.partition else { unreachable!() };
    wrong_subject.subject = CollectionSubject::Shared { resource: resource.clone() };
    assert_rule(
        SourceObservation::matches_focused_snapshot(&source, &wrong_subject),
        "telemetry.request.focused_snapshot_subject",
    );
}

#[test]
fn local_headers_and_scoped_history_keep_their_defensive_admission_rules() {
    use crate::facts::EngineFact;
    use culprit_postgres_knowledge::facts::PostgresFact;

    let mut derived = crate::derived_diagnosis::tests::description();
    let analysis_id = derived.analysis_id.clone();
    let selected = request(CollectionSelection::DerivedDiagnosis { analysis_id: analysis_id.clone() });
    derived.observed_from.clear();
    assert_rule(
        derived.matches_analysis(&analysis_id, &selected.budget),
        "telemetry.request.derived_description_valid",
    );
    let history = SampleHistoryDescription {
        from: FROM.into(),
        until: UNTIL.into(),
        observed_at: UNTIL.into(),
        available_from: None,
        available_until: None,
        expected_samples: 0,
        nominal_period_ms: None,
    };
    let source = source(SourceObservation::engine_retained_samples(
        history,
        EngineFact::Postgres(PostgresFact::ReadableSecondaryRecoveryScope),
    ));
    let selected = request(CollectionSelection::ResourceHistory { from: FROM.into(), until: UNTIL.into() });
    assert_rule(
        SourceObservation::matches_history_request(&source, &selected),
        "telemetry.request.scoped_resource_history_valid",
    );

    let attempt = CaptureIdentity { observation_id: "fixture".into(), revision: None };
    let control = CollectorConnectionDescription {
        attempt: attempt.clone(),
        snapshot_sha256: digest(b"snapshot"),
        observed_from: FROM.into(),
        observed_until: UNTIL.into(),
    };
    assert_rule(
        SourceObservation::matches_connection_attempt(&source, &attempt),
        "telemetry.request.connection_source_matches",
    );
    let mut wrong_route = source;
    wrong_route.observation = SourceObservation::CollectorConnection(control);
    assert_rule(
        SourceObservation::matches_connection_attempt(&wrong_route, &attempt),
        "telemetry.request.connection_source_matches",
    );
}
