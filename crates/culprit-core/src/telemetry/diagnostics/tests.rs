use super::{
    ActivityKey, ActivityRequestFocus, CollectionDescription, DiagnosticCheckpoint, DiagnosticCheckpointPart,
    DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticRecoveryProof, DiagnosticReport,
    DiagnosticRevision, DiagnosticScope, DiagnosticSignal, NativeIdentity, NativeRecordIdentity, SourceObservation,
};
use crate::telemetry::ActivityWaitFocusResult;
use crate::telemetry::NativeDataset;
use crate::telemetry::{ActivityWait, SnapshotDataset, StateSnapshotDescription};
use crate::telemetry::{ActivityWaitFocus, EngineDiagnosis};
use crate::telemetry::{EngineSignal, MssqlDiagnosticSignal};
use culprit_model::plan::digest;
use culprit_model::{CaptureIdentity, CaptureRevision, NativeActivityIdentity, SourceContinuity, StateSourceCoverage};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::collector_fleet::MissingIdentity;
use culprit_protocol::{ActivityPopulation, TelemetryStream};
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticEvidenceRef, DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue,
};
use culprit_protocol::{REPRESENTATION_VERSION, batch_id};

fn reference(id: &str) -> DiagnosticEvidenceRef {
    let capture = CaptureIdentity {
        observation_id: id.into(),
        revision: Some(CaptureRevision { outbox_id: "owner".into(), owner_epoch: "1".into(), sequence: "1".into() }),
    };
    DiagnosticEvidenceRef {
        origin: Default::default(),
        batch_id: batch_id(id, TelemetryStream::ActivityObservations).unwrap(),
        capture,
        manifest_sha256: digest(b"original manifest").into(),
        source_scope_id: activity_scope().receipt_scope_id().unwrap(),
        stream: TelemetryStream::ActivityObservations,
        native_key: NativeRecordIdentity::Activity(ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T07:00:42.1533333".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "request-start".into() }),
            transaction: None,
        }),
        record_id: digest(b"row").into(),
        payload_sha256: digest(b"payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    }
}
fn page_signal(reference: &DiagnosticEvidenceRef, resource: &str) -> DiagnosticSignal {
    let NativeRecordIdentity::Activity(key) = &reference.native_key else { panic!() };
    DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageWait {
        key: key.clone(),
        statement_identity: None,
        code: None,
        resource: culprit_model::wait_resources::ObservedWaitResource {
            kind: culprit_model::wait_resources::WaitResourceKind::MemoryPage,
            native: NativeIdentity::new(resource),
        },
    }))
}
fn activity_scope() -> DiagnosticScope {
    DiagnosticScope {
        partition: culprit_protocol::SourcePartition::Target,
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "db",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        source: "activity".into(),
        native_epoch: Some("native-start".into()),
        population: DiagnosticPopulation::Activity {
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
        },
        measurement_scope: culprit_model::MeasurementScope::Database,
        only_writer: false,
        hidden_start: None,
    }
}
fn episode() -> DiagnosticEpisode {
    DiagnosticEpisode::start(
        activity_scope(),
        page_signal(&reference("baseline"), "5:1:42"),
        culprit_model::UtcInstant::parse("2026-11-14T08:00:00Z").unwrap(),
        reference("baseline"),
    )
    .unwrap()
}
fn revision() -> DiagnosticRevision {
    let episode = episode();
    let mut revision = DiagnosticRevision {
        id: String::new(),
        controller_version: 1,
        inputs: vec![episode.latest.clone()],
        episode,
        previous_revision: None,
        investigation: None,
        analyzed_at: culprit_model::UtcInstant::parse("2026-11-14T08:01:00Z").unwrap(),
    };
    revision.id = revision.expected_id().unwrap();
    revision
}
/// A new incident about this names the earlier one that nobody could follow. The next request that waits for the same can
/// open it.
#[test]
fn the_same_trouble_is_the_same_kind_of_wait_for_the_same_thing() {
    use culprit_protocol::{ActivityWaitOwner, blocking::WaitHead, diagnostic_revision::RevisionSignal};
    let NativeRecordIdentity::Activity(first) = reference("baseline").native_key else { panic!() };
    let mut second = first.clone();
    second.session.id = "43".into();
    let wait = |key: &ActivityKey, head: Option<&str>| DiagnosticSignal::LockWait {
        key: key.clone(),
        head: head.map(|id| WaitHead {
            owner: ActivityWaitOwner::Session { id: id.into(), generation: Some("2020-01-01T07:00:00".into()) },
            transaction: None,
        }),
    };
    let same = |one: &DiagnosticSignal, other: &DiagnosticSignal| {
        assert_eq!(one.is_same_trouble(other), other.is_same_trouble(one));
        one.is_same_trouble(other)
    };
    assert!(same(&wait(&first, None), &wait(&first, None)));
    assert!(!same(&wait(&first, None), &wait(&second, None)), "nobody knows whom they wait for");
    assert!(same(&wait(&first, Some("7")), &wait(&second, Some("7"))));
    assert!(!same(&wait(&first, Some("7")), &wait(&second, Some("8"))));
    let page = |key: &ActivityKey, page: &str| {
        let mut evidence = reference("baseline");
        evidence.native_key = NativeRecordIdentity::Activity(key.clone());
        page_signal(&evidence, page)
    };
    assert!(same(&page(&first, "5:1:42"), &page(&second, "5:1:42")));
    assert!(!same(&page(&first, "5:1:42"), &page(&second, "5:1:43")));
    assert!(!same(&page(&first, "5:1:42"), &wait(&first, None)), "another kind of trouble of the same request");
    assert_eq!((wait(&first, None).opened_by(), page(&first, "5:1:42").opened_by()), ("LockWait", "PageWait"));
}

#[test]
fn a_failure_that_repeats_is_the_same_trouble_only_for_the_same_error_and_statement() {
    let repeats = |error: &str, statement: Option<&str>| DiagnosticOriginalCondition::RepeatedFailure {
        error: error.into(),
        statement: statement.map(|text| culprit_model::Digest::sha256(text.as_bytes())),
    };
    let first = repeats("40001", Some("update orders"));
    assert!(first.is_same_trouble(&repeats("40001", Some("update orders"))));
    for other in
        [repeats("40P01", Some("update orders")), repeats("40001", Some("update stock")), repeats("40001", None)]
    {
        assert!(!first.is_same_trouble(&other), "{other:?}");
    }
    assert!(!first.is_same_trouble(&DiagnosticOriginalCondition::DeadlockEvent));
}

#[test]
fn one_observation_cannot_move_the_episode_clock_on_a_detached_revision() {
    let mut row = revision();
    assert!(row.is_valid());
    row.episode.last_seen_at = culprit_model::UtcInstant::parse("2026-11-14T08:00:00.000000001Z").unwrap();
    row.id = row.expected_id().unwrap();
    let reopened: DiagnosticRevision = serde_json::from_slice(&serde_json::to_vec(&row).unwrap()).unwrap();
    assert!(!reopened.episode.is_valid());
    assert!(!reopened.is_valid());
    assert!(reopened.referenced_evidence().is_err());
}

#[test]
fn latest_and_peak_must_still_belong_to_the_original_scope_after_round_trip() {
    let mut current = episode();
    current.latest = reference("later");
    current.peak = Some(reference("peak"));
    let wire = serde_json::to_value(&current).unwrap();
    let decoded: DiagnosticEpisode = serde_json::from_value(wire).unwrap();
    assert_eq!(decoded, current);
    assert!(decoded.is_valid());
    let mut changed = decoded.clone();
    changed.latest.source_scope_id = digest(b"foreign-scope");
    assert!(changed.latest.is_valid());
    assert!(!changed.is_valid());
    let mut changed = decoded;
    changed.peak.as_mut().unwrap().source_scope_id = digest(b"foreign-scope");
    assert!(changed.peak.as_ref().unwrap().is_valid());
    assert!(!changed.is_valid());
}

#[test]
fn matching_each_other_does_not_bind_observations_to_a_different_activity_population() {
    let mut episode = episode();
    episode.scope.native_epoch = Some("different-native-start".into());
    episode.id = episode.expected_id().unwrap();
    assert_eq!(episode.first, episode.latest);
    assert!(!episode.is_valid());
}

#[test]
fn row_receipt_identity_preserves_ordinal_and_generation_and_tells_nothing_of_the_original() {
    let row = reference("baseline");
    assert!(row.is_valid());
    let key = row.key().unwrap();
    let mut changed = row.clone();
    changed.row_ordinal = 1;
    assert_ne!(changed.key().unwrap(), key);
    changed = row.clone();
    changed.manifest_sha256 = digest(b"different original manifest").into();
    assert_eq!(changed.key().unwrap(), key, "a reader sees the key, so it can't cover hidden values");
    assert_ne!(changed, row, "the original itself still counts");
    changed = row.clone();
    changed.capture.revision.as_mut().unwrap().owner_epoch = "01".into();
    assert!(!changed.is_valid());
    changed = row.clone();
    changed.stream = TelemetryStream::OperationalSamples;
    assert!(!changed.is_valid());
    changed = row;
    changed.native_key = NativeRecordIdentity::Activity(ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "".into() },
        request: None,
        transaction: None,
    });
    assert!(!changed.is_valid());
}
#[test]
fn a_positive_capture_cannot_also_prove_recovery_even_with_another_manifest() {
    let mut episode = episode();
    episode.latest = reference("most-recent");
    episode.peak = Some(reference("most-expensive"));
    episode.lifecycle = DiagnosticLifecycle::Resolved;
    episode.recovery =
        Some(DiagnosticRecoveryProof::CompleteScope { capture: reference("distinct-inventory").capture_ref() });
    assert!(episode.is_valid());
    for witness in [&episode.first, &episode.latest, episode.peak.as_ref().unwrap()] {
        for manifest in [&witness.manifest_sha256, &digest(b"replacement").into()] {
            let mut capture = witness.capture_ref();
            capture.manifest_sha256 = manifest.clone();
            let mut reused = episode.clone();
            reused.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture });
            assert!(!reused.is_valid(), "reused {} as the recovery inventory", witness.capture.observation_id);
        }
    }
}

#[test]
fn resolution_and_analysis_are_independent_and_missing_scope_cannot_prove_recovery() {
    let mut episode = episode();
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(episode.retained_in_checkpoint());
    episode.lifecycle = DiagnosticLifecycle::Resolved;
    assert!(!episode.is_valid());
    episode.recovery =
        Some(DiagnosticRecoveryProof::CompleteScope { capture: reference("complete-empty").capture_ref() });
    assert!(episode.is_valid());
    assert!(episode.retained_in_checkpoint(), "recovered-before-analysis work remains durable");
    episode.analysis = DiagnosticAnalysisStatus::Unresolved;
    episode.issue = Some(DiagnosticAnalysisIssue::EvidenceUnavailable);
    assert!(!episode.retained_in_checkpoint());
    let scope = episode.scope.clone();
    episode.scope.native_epoch = None;
    assert!(!episode.is_valid());
    use culprit_model::coverage::StateSourceCoverage;
    let poll = |coverage: StateSourceCoverage| culprit_protocol::ActivitySnapshotDescription {
        database_writable: None,
        epoch: scope.native_epoch.clone(),
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:00Z".into(),
        at: "2020-01-01T00:00:00Z".into(),
        scope: culprit_model::MeasurementScope::Database,
        population: culprit_protocol::ActivityPopulation::ClientBackends,
        native_rows: coverage.records,
        counted: Default::default(),
        observations: coverage.records,
        coverage,
    };
    for coverage in [
        StateSourceCoverage::observed(scope.source.clone(), 1, false),
        StateSourceCoverage::unavailable(scope.source.clone(), culprit_model::ErrorCode::Timeout, None),
        StateSourceCoverage::not_applicable(scope.source.clone()),
        StateSourceCoverage::collected("another-source".into(), 0),
    ] {
        assert!(!scope.can_resolve_activity(&poll(coverage)));
    }
    assert!(scope.can_resolve_activity(&poll(StateSourceCoverage::collected(scope.source.clone(), 0))));
    assert!(scope.can_resolve_activity(&poll(StateSourceCoverage::collected(scope.source.clone(), 1))));
}
#[test]
fn analysis_success_requires_a_durable_typed_result_and_contiguous_revision() {
    let mut row = revision();
    assert!(row.is_valid());
    row.episode.analysis = DiagnosticAnalysisStatus::Analyzed;
    row.id = row.expected_id().unwrap();
    assert!(!row.is_valid());
    let mut result = reference("detail");
    result.stream = TelemetryStream::OperationalSamples;
    result.batch_id = batch_id("detail", result.stream).unwrap();
    result.native_key = NativeRecordIdentity::Operational { source: "page wait targets".into(), key: digest(b"page") };
    row.episode.report = Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageWait {
        observation: result.clone(),
        blocking_contexts: vec![],
        after_wait: false,
    })));
    row.id = row.expected_id().unwrap();
    assert!(!row.is_valid(), "result must be one of the exact input receipts");
    row.inputs.push(result);
    row.id = row.expected_id().unwrap();
    assert!(row.is_valid());
    row.episode.revision = "3".parse().unwrap();
    row.previous_revision = Some(culprit_protocol::EpisodeRevision::FIRST);
    row.id = row.expected_id().unwrap();
    assert!(!row.is_valid());
    row.previous_revision = Some("2".parse().unwrap());
    row.id = row.expected_id().unwrap();
    assert!(row.is_valid());
}
#[test]
fn a_checkpoint_preserves_distinct_pending_episodes_and_rejects_other_targets_or_duplicates() {
    let first = episode();
    let mut second = first.clone();
    second.signal = page_signal(&second.first, "5:1:43");
    second.id = second.expected_id().unwrap();
    let mut checkpoint = DiagnosticCheckpoint {
        controller_version: 1,
        target: first.scope.target.clone(),
        input: first.first.capture_ref(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![first.clone(), second],
    };
    assert!(checkpoint.is_valid());
    assert_eq!(checkpoint.episodes.len(), 2);
    checkpoint.episodes.push(first);
    assert!(!checkpoint.is_valid());
    checkpoint.episodes.pop();
    checkpoint.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "other",
        "fixture.invalid",
        1433,
        None,
    )
    .into();
    assert!(!checkpoint.is_valid());
}
#[test]
fn immutable_revision_identity_does_not_change_with_retry_clock_or_rendering_language() {
    let row = revision();
    let mut retried = row.clone();
    retried.analyzed_at = culprit_model::UtcInstant::parse("2026-11-14T08:03:00Z").unwrap();
    assert_eq!(retried.expected_id().unwrap(), row.id);
    assert!(retried.is_valid());
    let encoded = serde_json::to_string(&row).unwrap();
    assert_eq!(serde_json::from_str::<DiagnosticRevision>(&encoded).unwrap(), row);
    assert!(!encoded.contains("SELECT"));
}

#[test]
fn segmented_checkpoint_requires_every_part_exactly_once_and_never_drops_an_episode() {
    let first = episode();
    let mut other = first.clone();
    other.signal = page_signal(&other.first, "5:1:44");
    other.id = other.expected_id().unwrap();
    let mut first = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: 1,
        target: first.scope.target.clone(),
        input: first.first.capture_ref(),
        part: 0,
        parts: 2,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![first],
    };
    first.id = first.expected_id().unwrap();
    let mut second = first.clone();
    second.part = 1;
    second.id = second.expected_id().unwrap();
    second.episodes = vec![other];
    assert_ne!(first.key().unwrap(), second.key().unwrap());
    assert_eq!(DiagnosticCheckpointPart::assemble(vec![second.clone(), first.clone()]).unwrap().episodes.len(), 2);
    assert!(DiagnosticCheckpointPart::assemble(vec![first.clone()]).is_err());
    assert!(DiagnosticCheckpointPart::assemble(vec![first.clone(), first.clone()]).is_err());
    second.input.manifest_sha256 = digest(b"another input").into();
    assert!(DiagnosticCheckpointPart::assemble(vec![first, second]).is_err());
}

#[test]
fn a_start_does_not_invent_a_peak_and_deferred_work_requires_a_machine_reason() {
    let mut pending = episode();
    assert!(pending.peak.is_none());
    pending.analysis = DiagnosticAnalysisStatus::Deferred;
    assert!(!pending.is_valid());
    pending.issue = Some(DiagnosticAnalysisIssue::CostUnqualified);
    assert!(pending.is_valid());
    pending.analysis = DiagnosticAnalysisStatus::Unresolved;
    pending.issue = None;
    assert!(!pending.is_valid());
    pending.issue = Some(DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Statement });
    assert!(pending.is_valid());
}

fn focused_episode() -> (DiagnosticEpisode, ActivityWaitFocus) {
    let mut episode = episode();
    let mut original = super::super::activity::tests::request("42");
    let NativeRecordIdentity::Activity(key) = &episode.first.native_key else { panic!() };
    original.key = key.clone();
    original.database = Some("db".into());
    let resource = culprit_model::wait_resources::ObservedWaitResource {
        kind: culprit_model::wait_resources::WaitResourceKind::MemoryPage,
        native: NativeIdentity::new("5:1:42"),
    };
    let token = NativeIdentity::new("exact-native-token");
    let DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageWait { statement_identity, .. })) =
        &mut episode.signal
    else {
        panic!()
    };
    *statement_identity = Some(token.clone());
    episode.id = episode.expected_id().unwrap();
    original.statement_identity = Some(token.clone());
    original.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![resource.clone()],
        native_type: Some("PAGELATCH_EX".into()),
        elapsed_ms: Some(culprit_model::Counter::new(1000)),
        owners: vec![],
        resources: None,
    });
    let focus = ActivityWaitFocus {
        participant: ActivityRequestFocus {
            database_writable: None,
            partition: culprit_protocol::SourcePartition::Target,
            parent: episode.first.clone(),
            target: episode.scope.target.clone(),
            source: episode.scope.source.clone(),
            epoch: episode.scope.native_epoch.clone(),
            original_observed_at: episode.first_seen_at.to_string(),
            original,
            statement_identity: Some(token),
        },
        resource,
    };
    (episode, focus)
}

#[test]
fn an_activity_receipt_cannot_be_substituted_or_redated_inside_the_same_episode() {
    let (mut episode, focus) = focused_episode();
    episode.latest = reference("later");
    episode.last_seen_at = culprit_model::UtcInstant::parse("2026-11-14T08:01:00Z").unwrap();
    episode.peak = Some(reference("peak"));
    assert!(episode.is_valid());

    let mut intermediate = focus.clone();
    intermediate.participant.parent = reference("displaced");
    intermediate.participant.original_observed_at = "2026-11-14T08:00:15Z".into();
    assert!(episode.matches_page_wait_focus(&intermediate));
    intermediate.participant.original_observed_at = "2026-11-14T08:01:00.000000001Z".into();
    assert!(!episode.matches_page_wait_focus(&intermediate));

    for (reference, at) in [
        (&episode.first, "2026-11-14T08:00:00Z"),
        (episode.peak.as_ref().unwrap(), "2026-11-14T08:00:30Z"),
        (&episode.latest, "2026-11-14T08:01:00Z"),
    ] {
        let mut original = focus.clone();
        original.participant.parent = reference.clone();
        original.participant.original_observed_at = at.into();
        assert!(episode.matches_page_wait_focus(&original));

        let mut substituted = original.clone();
        substituted.participant.parent.payload_sha256 = digest(b"another original row").into();
        assert!(substituted.is_valid());
        assert!(!episode.matches_page_wait_focus(&substituted), "the capture cannot certify a different payload");
        if reference != episode.peak.as_ref().unwrap() {
            original.participant.original_observed_at = "2026-11-14T08:00:20Z".into();
            assert!(original.is_valid());
            assert!(!episode.matches_page_wait_focus(&original), "a known endpoint carries its own clock");
        }
    }
}

#[test]
fn a_question_about_a_page_belongs_to_the_incident_of_its_resource_scope_and_clock() {
    let (mut episode, focus) = focused_episode();
    episode.latest = reference("later");
    episode.last_seen_at = culprit_model::UtcInstant::parse("2026-11-14T08:01:00Z").unwrap();
    assert!(episode.matches_page_wait_focus(&focus));
    let mut other_actor = focus.clone();
    other_actor.participant.parent = reference("another waiter of a poll in between");
    other_actor.participant.original_observed_at = "2026-11-14T08:00:15Z".into();
    other_actor.participant.original.key.session.id = "43".into();
    other_actor.participant.parent.native_key =
        NativeRecordIdentity::Activity(other_actor.participant.original.key.clone());
    let mut other_statement = focus.clone();
    other_statement.participant.statement_identity = Some(NativeIdentity::new("another-native-token"));
    other_statement.participant.original.statement_identity = other_statement.participant.statement_identity.clone();
    let mut other_resource = focus.clone();
    other_resource.resource.native = NativeIdentity::new("5:1:43");
    other_resource.participant.original.wait.as_mut().unwrap().identified_resources =
        vec![other_resource.resource.clone()];
    let mut other_scope = focus.clone();
    other_scope.participant.parent.source_scope_id = digest(b"another-native-scope");
    let mut other_epoch = focus.clone();
    other_epoch.participant.epoch = Some("another-native-epoch".into());
    let mut other_source = focus.clone();
    other_source.participant.source = "another-native-source".into();
    let mut outside_episode = focus;
    outside_episode.participant.parent = reference("a poll after the last one");
    outside_episode.participant.original_observed_at = "2026-11-14T08:01:01Z".into();
    for another_waiter in [other_actor, other_statement] {
        assert!(episode.matches_page_wait_focus(&another_waiter), "everybody who waits for the page belongs to it");
    }
    for changed in [other_resource, other_scope, other_epoch, other_source, outside_episode] {
        assert!(changed.is_valid(), "the other native question remains independently valid");
        assert!(!episode.matches_page_wait_focus(&changed));
    }
}

#[test]
fn a_focused_page_wait_requires_the_original_page_dataset_and_its_exact_window() {
    let (episode, focus) = focused_episode();
    let result = ActivityWaitFocusResult {
        focus,
        observed_from: "2026-11-14T08:01:00Z".into(),
        observed_until: "2026-11-14T08:01:01Z".into(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::Missing,
        wait: PageWaitRelation::Unqualified,
        waiters: None,
    };
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: episode.scope.target.clone(),
        source: "focused-page".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                observed_from: result.observed_from.clone(),
                observed_until: result.observed_until.clone(),
                records: 0,
                sources: vec![StateSourceCoverage::not_applicable("page wait targets".into())],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result: Box::new(result) }),
        ),
    };
    assert!(source.observation.covers_request());
    assert!(source.focused_page_wait().is_some());
    // A coordinator can disappear during the second check, leaving its one recorded point.
    let mut rechecked = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut rechecked.observation else { panic!() };
    snapshot.records = 1;
    snapshot.sources = vec![StateSourceCoverage::observed("page wait targets".into(), 1, false)];
    assert!(rechecked.observation.covers_request());
    for field in ["dataset", "from", "until", "multiple-rows"] {
        let mut changed = source.clone();
        let SourceObservation::Snapshot { snapshot, .. } = &mut changed.observation else { panic!() };
        match field {
            "dataset" => snapshot.dataset = SnapshotDataset::Operational,
            "from" => snapshot.observed_from = "2026-11-14T08:00:59Z".into(),
            "until" => snapshot.observed_until = "2026-11-14T08:01:02Z".into(),
            "multiple-rows" => {
                snapshot.records = 2;
                snapshot.sources = vec![StateSourceCoverage::observed("page wait targets".into(), 2, false)];
            }
            _ => unreachable!(),
        }
        assert!(snapshot.is_valid(), "{field}");
        assert!(!changed.observation.covers_request(), "{field}");
        assert!(changed.focused_page_wait().is_none(), "{field}");
    }
}

mod ancestry;
mod inputs;
mod originals;
