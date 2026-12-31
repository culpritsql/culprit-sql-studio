use super::{
    ActivityObservation, CollectionDescription, Fixture, PageWaitObservation, Result, Scenario, SnapshotDataset,
    WaitResourceKind, fixture, fixture_of_a_server,
};
use crate::facts::{EngineFact, MssqlFact};
use crate::telemetry::EngineDiagnosis;
use crate::telemetry::EngineFocus;
use crate::telemetry::MssqlPageTaskHolder;
use crate::telemetry::NativeDataset;
use crate::telemetry::SourceReadQuestion;
use crate::telemetry::diagnostic_custody::eligible_source;
use crate::telemetry::{
    DiagnosticActivityRow, DiagnosticCheckpoint, DiagnosticFocus, DiagnosticObservationUpdate, DiagnosticOriginalRow,
    DiagnosticRecoveryProof, DiagnosticReport, DiagnosticSignal, ExportedRecord, SourceObservation,
    StateSnapshotDescription, TelemetryRecord, analyze_diagnostic_own_answer, is_proven, observe_diagnostic_activity,
    observe_diagnostic_later_read,
};
use crate::telemetry::{EngineSignal, MssqlDiagnosticSignal};
use culprit_model::plan::digest;
use culprit_model::wait_resources::ObservedWaitResource;
use culprit_model::{
    CaptureIdentity, CaptureRevision, NativeIdentity, SharedResourceIdentity, SourceContinuity, StateSourceCoverage,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_mssql::request_work::page_waits::holders::PageTaskHolderRelation;
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::diagnostic_revision::ReadLacks;
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticLifecycle, MAX_DIAGNOSTIC_EPISODES, collector_fleet::ActivityPolicy,
};
use culprit_protocol::{DiagnosticEvidenceRef, SourcePartition};

fn observe(scenario: &Scenario, previous: Option<&DiagnosticCheckpoint>) -> Result<DiagnosticObservationUpdate> {
    observe_diagnostic_later_read(
        &scenario.page_source,
        &scenario.page_ref.capture_ref(),
        &[DiagnosticOriginalRow { reference: &scenario.page_ref, record: &scenario.page_record() }],
        &scenario.frame(true),
        previous,
        "2026-11-13T10:02:00Z",
        None,
    )
}

/// What a poll of this minute with these requests says about the incidents.
fn poll(
    scenario: &Scenario,
    minute: u32,
    (rows, complete): (&[ActivityObservation], bool),
    previous: &DiagnosticCheckpoint,
) -> DiagnosticObservationUpdate {
    let mut source = scenario.source.clone();
    let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    native.at = format!("2026-11-13T10:{minute:02}:00Z");
    (native.observed_from, native.observed_until) = (native.at.clone(), native.at.clone());
    let count = u32::try_from(rows.len()).unwrap();
    (native.native_rows, native.observations) = (count, count);
    native.coverage = StateSourceCoverage::observed(source.source.clone(), count, complete);
    let capture = CaptureIdentity {
        observation_id: format!("poll of minute {minute}"),
        revision: Some(CaptureRevision {
            outbox_id: "controlled-original-page-fixture".into(),
            owner_epoch: "1".into(),
            sequence: (minute + 10).to_string(),
        }),
    };
    let manifest = digest(b"controlled later Activity manifest");
    let roster = culprit_portable_roster::builtin_roster();
    let owner = crate::test_support::engine(&roster, &source.target.engine());
    let references = rows.iter().zip(0..).map(|(row, ordinal)| {
        let exported = ExportedRecord::new_in(&source, &capture, TelemetryRecord::from(row.clone()), owner).unwrap();
        DiagnosticEvidenceRef::from_export(&source, &manifest, &exported, ordinal).unwrap()
    });
    let references = references.collect::<Vec<_>>();
    let rows = rows.iter().zip(&references);
    let rows = rows.map(|(observation, reference)| DiagnosticActivityRow { reference, observation });
    let input = DiagnosticCaptureRef {
        capture: capture.clone(),
        manifest_sha256: manifest.clone().into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let analyzed_at = format!("2026-11-13T10:{minute:02}:01Z");
    let policy = ActivityPolicy::default();
    observe_diagnostic_activity(&source, &input, &rows.collect::<Vec<_>>(), Some(previous), &policy, &analyzed_at)
        .unwrap()
}

#[test]
fn parallel_task_incident_retains_both_receipts_while_its_coordinator_waits_on_something_else() {
    let scenario = Scenario::new();
    let update = observe(&scenario, None).unwrap();
    assert_eq!(update.revisions.len(), 1);
    assert_eq!(update.checkpoint.episodes.len(), 1);
    let episode = &update.checkpoint.episodes[0];
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Uncertain);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(episode.recovery.is_none());
    assert_eq!(episode.first, scenario.page_ref);
    assert_eq!(episode.latest, scenario.page_ref);
    assert_eq!(episode.first_seen_at.as_str(), scenario.page.task_wait.as_ref().unwrap().observed_at);
    assert_eq!(episode.last_seen_at, episode.first_seen_at);
    assert_eq!(episode.scope.source, scenario.source.source);
    assert_eq!(update.revisions[0].inputs, [scenario.page_ref.clone(), scenario.refs[0].clone()]);
    assert_eq!(scenario.rows[0].wait.as_ref().unwrap().native_type.as_deref(), Some("CXCONSUMER"));
    assert!(scenario.rows[0].wait.as_ref().unwrap().identified_resources.is_empty());
    let (_, question) = &update.focuses[0];
    let DiagnosticFocus::Engine(EngineFocus::Mssql(crate::telemetry::MssqlDiagnosticFocus::PageTaskHolders { focus })) =
        question
    else {
        panic!("actual task question")
    };
    assert!(episode.matches_focus(question));
    assert!(episode.matches_page_task_holder_focus(focus));
    assert!(question.page_wait().is_none());
    assert_eq!(focus.task, scenario.page.task_wait.clone().unwrap());
    let restored: DiagnosticCheckpoint =
        serde_json::from_slice(&serde_json::to_vec(&update.checkpoint).unwrap()).unwrap();
    assert_eq!(restored, update.checkpoint);
}

/// The poll of a whole server sees the same wait. Its connection can't say what the page belongs to, but the server says who
/// holds it. The same is true for a page of tempdb after the poll of one database, and for every page before SQL Server 2019.
#[test]
fn a_task_opens_an_incident_that_asks_who_holds_its_page_even_if_nobody_knows_the_page() {
    use culprit_mssql::request_work::page_waits::PageWaitResolution::{PermissionDenied, Unsupported};
    let (server, tempdb, database) = (Scenario::of_a_server, Scenario::in_tempdb, Scenario::new);
    for scenario in [server(), server().hiding_the_page(Unsupported), server().hiding_the_page(PermissionDenied)] {
        asks_who_holds_the_page(&scenario, None);
    }
    for scenario in [tempdb(), tempdb().hiding_the_page(PermissionDenied), database().hiding_the_page(Unsupported)] {
        asks_who_holds_the_page(&scenario, Some(true));
    }
}

/// The tasks of a server lead to incidents only if they say which server that is, since when it runs and nothing about a role.
#[test]
fn tasks_of_a_server_that_nobody_can_name_open_no_incident() {
    let of_a_server = Scenario::of_a_server().page_source;
    let SourcePartition::InstanceLocal { member, epoch } = of_a_server.partition.clone() else { panic!("a server") };
    let other = member.clone().map(|server| SharedResourceIdentity { native: NativeIdentity::new("other"), ..server });
    let opens = |partition: SourcePartition, role: Option<bool>| {
        let mut source = CollectionDescription { partition, ..of_a_server.clone() };
        let SourceObservation::Snapshot {
            scope: Some(EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { database_writable, .. })),
            ..
        } = &mut source.observation
        else {
            panic!("the tasks of a poll")
        };
        *database_writable = role;
        eligible_source(&source, None).unwrap()
    };
    assert!(opens(of_a_server.partition.clone(), None));
    assert!(!opens(SourcePartition::Target, None), "it says nothing about itself");
    assert!(!opens(SourcePartition::InstanceLocal { member: member.clone(), epoch: None }, None), "since when?");
    assert!(!opens(SourcePartition::InstanceLocal { member: other, epoch: epoch.clone() }, None), "another server");
    assert!(!opens(SourcePartition::InstanceLocal { member, epoch }, Some(true)), "only a database has a role");
}

fn asks_who_holds_the_page(scenario: &Scenario, writable: Option<bool>) {
    assert!(scenario.page.target.is_none());
    assert!(eligible_source(&scenario.page_source, None).unwrap(), "the collector has to look for incidents in it");
    let update = observe(scenario, None).unwrap();
    let [episode] = update.checkpoint.episodes.as_slice() else { panic!("{:?}", update.checkpoint) };
    let DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait {
        task,
        database_writable,
        ..
    })) = &episode.signal
    else {
        panic!("{:?}", episode.signal)
    };
    assert_eq!((Some(&**task), *database_writable), (scenario.page.task_wait.as_ref(), writable));
    let [(_, question)] = update.focuses.as_slice() else { panic!("one question") };
    let DiagnosticFocus::Engine(EngineFocus::Mssql(crate::telemetry::MssqlDiagnosticFocus::PageTaskHolders { focus })) =
        question
    else {
        panic!("{question:?}")
    };
    assert!(focus.is_valid() && focus.target.is_none());
    assert!(episode.matches_page_task_holder_focus(focus));
    let replay = observe(scenario, Some(&update.checkpoint)).unwrap();
    assert!(replay.revisions.is_empty() && replay.checkpoint == update.checkpoint);
}

#[test]
fn task_populations_bind_every_row_to_the_declared_input_before_opening_an_episode() {
    let scenario = Scenario::new();
    let mut other = Scenario::new();
    other.rebind_page_as("independent-source-with-identical-task");
    let input = scenario.page_ref.capture_ref();
    let frame = scenario.frame(true);
    let analyze = |rows: &[DiagnosticOriginalRow<'_>]| {
        observe_diagnostic_later_read(&scenario.page_source, &input, rows, &frame, None, "2026-11-13T10:02:00Z", None)
    };
    let record = scenario.page_record();
    let row = || DiagnosticOriginalRow { reference: &scenario.page_ref, record: &record };
    let foreign = DiagnosticOriginalRow { reference: &other.page_ref, record: &other.page_record() };
    assert!(observe(&other, None).is_ok(), "the second capture is valid in isolation");
    assert!(analyze(&[]).is_err());
    assert!(analyze(&[row(), row()]).is_err());
    assert!(analyze(&[foreign]).is_err());
    assert_eq!(analyze(&[row()]).unwrap().revisions.len(), 1);
}

#[test]
fn one_population_preserves_input_order_and_replays_both_task_points_without_another_revision() {
    let mut first = Scenario::new();
    let mut second = Scenario::new();
    let task = second.page.task_wait.as_mut().unwrap();
    task.task_address = "0000000000000052".into();
    task.execution_context_id += 1;
    // Everybody who waits for one page is one case.
    wait_for_page(&mut second.page, 43);
    for (ordinal, scenario) in [&mut first, &mut second].into_iter().enumerate() {
        let SourceObservation::Snapshot { snapshot, .. } = &mut scenario.page_source.observation else {
            panic!("expected a task population");
        };
        snapshot.records = 2;
        snapshot.sources = vec![StateSourceCoverage::observed(scenario.page.source.clone(), 2, false)];
        scenario.rebind_page_at("two-parallel-task-points", ordinal as u32);
    }
    let input = first.page_ref.capture_ref();
    let frame = first.frame(true);
    let mut rows = [
        DiagnosticOriginalRow { reference: &first.page_ref, record: &first.page_record() },
        DiagnosticOriginalRow { reference: &second.page_ref, record: &second.page_record() },
    ];
    let analyze = |rows: &[DiagnosticOriginalRow<'_>], previous: Option<&DiagnosticCheckpoint>| {
        observe_diagnostic_later_read(&first.page_source, &input, rows, &frame, previous, "2026-11-13T10:02:00Z", None)
    };
    let update = analyze(&rows, None).unwrap();
    assert_eq!(update.revisions.len(), 2);
    assert_eq!(update.focuses.len(), 2);
    assert_eq!(update.checkpoint.episodes.len(), 2);
    for (row, revision) in rows.iter().zip(&update.revisions) {
        assert_eq!(&revision.episode.first, row.reference);
        assert_eq!(revision.inputs, [row.reference.clone(), first.refs[0].clone()]);
    }
    let replay = analyze(&rows, Some(&update.checkpoint)).unwrap();
    assert!(replay.revisions.is_empty());
    assert_eq!(replay.checkpoint, update.checkpoint);
    assert_eq!(replay.focuses, update.focuses);
    rows.reverse();
    assert!(analyze(&rows, None).is_err());
}

/// Each of these goes on until its request ends, so a busy server can fill the checkpoint with them.
#[test]
fn a_task_point_finds_room_when_the_checkpoint_is_full() {
    let mut scenario = Scenario::new();
    let mut full = observe(&scenario, None).unwrap().checkpoint;
    for index in 1..MAX_DIAGNOSTIC_EPISODES {
        wait_for_page(&mut scenario.page, 100 + u32::try_from(index).unwrap());
        scenario.rebind_page_as(&format!("page-{index}"));
        full.episodes.extend(observe(&scenario, None).unwrap().checkpoint.episodes);
    }
    wait_for_page(&mut scenario.page, 99);
    scenario.rebind_page_as("one more");
    let next = observe(&scenario, Some(&full)).unwrap();
    assert_eq!(next.revisions.len(), 1);
    assert_eq!(next.checkpoint.episodes.len(), MAX_DIAGNOSTIC_EPISODES * 3 / 4 + 1);
}

/// Which task of the request waits doesn't matter. Whoever holds another page is somebody else.
#[test]
fn a_later_read_of_the_same_task_or_page_goes_on_with_the_incident_and_another_page_opens_one() {
    let scenario = Scenario::new();
    let first = observe(&scenario, None).unwrap();
    let opened = &first.checkpoint.episodes[0];
    let replay = observe(&scenario, Some(&first.checkpoint)).unwrap();
    assert!(replay.revisions.is_empty());
    assert_eq!(replay.checkpoint, first.checkpoint);
    assert_eq!(replay.focuses, first.focuses);

    let mut at_the_same_time = Scenario::new();
    at_the_same_time.rebind_page_as("another read of the same moment");
    let same = observe(&at_the_same_time, Some(&replay.checkpoint)).unwrap();
    assert!(same.revisions.is_empty() && same.focuses.is_empty());
    assert_eq!(same.checkpoint.episodes, first.checkpoint.episodes);

    let another_task = |page: &mut PageWaitObservation| {
        let task = page.task_wait.as_mut().unwrap();
        task.task_address = "0000000000000052".into();
        task.execution_context_id += 1;
    };
    let mut before = same.checkpoint;
    for seen in [Scenario::read_at_second(10, |_| ()), Scenario::read_at_second(20, another_task)] {
        let next = observe(&seen, Some(&before)).unwrap();
        let [revision] = next.revisions.as_slice() else { panic!("{:?}", next.revisions) };
        let episode = &revision.episode;
        assert_eq!((&episode.id, &episode.first), (&opened.id, &opened.first));
        assert_eq!((&episode.latest, episode.lifecycle), (&seen.page_ref, DiagnosticLifecycle::Uncertain));
        assert_eq!(episode.last_seen_at.as_str(), seen.page.task_wait.as_ref().unwrap().observed_at);
        assert!(revision.is_valid() && revision.inputs.contains(&seen.page_ref));
        assert!(next.focuses.is_empty(), "its question is still about the first task");
        assert_eq!(next.checkpoint.episodes, std::slice::from_ref(episode));
        before = next.checkpoint;
    }
    let elsewhere = Scenario::read_at_second(30, |page| wait_for_page(page, 43));
    let next = observe(&elsewhere, Some(&before)).unwrap();
    assert_eq!((next.revisions.len(), next.focuses.len()), (1, 1));
    assert_eq!(next.checkpoint.episodes[0], before.episodes[0]);
    assert_eq!(next.checkpoint.episodes[1].first, elsewhere.page_ref);
}

fn wait_for_page(page: &mut PageWaitObservation, page_id: u32) {
    let task = page.task_wait.as_mut().unwrap();
    task.resource.native.id = format!("5:1:{page_id}");
    page.resource = task.resource.clone();
    page.observed_address.as_mut().unwrap().page_id = page_id;
    page.target.as_mut().unwrap().header.page_id = page_id;
}

#[test]
fn missing_original_authority_or_rows_stays_unavailable_without_becoming_an_empty_healthy_incident() {
    for missing in ["activity-role", "page-role", "activity-owner", "page-owner", "activity-row", "partial-read"] {
        let mut scenario = Scenario::new();
        match missing {
            "activity-role" => {
                let SourceObservation::Activity { snapshot: native, header: None, scope: None } =
                    &mut scenario.source.observation
                else {
                    panic!()
                };
                native.database_writable = None;
            }
            "page-role" => {
                let SourceObservation::Snapshot {
                    header: None,
                    scope:
                        Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                            database_writable,
                            ..
                        })),
                    ..
                } = &mut scenario.page_source.observation
                else {
                    panic!()
                };
                *database_writable = None;
            }
            "activity-owner" => scenario.source.partition = SourcePartition::Target,
            "page-owner" => scenario.page_source.partition = SourcePartition::Target,
            "activity-row" => {
                scenario.rows.clear();
                let SourceObservation::Activity { snapshot: native, header: None, scope: None } =
                    &mut scenario.source.observation
                else {
                    panic!()
                };
                native.observations = 0;
                native.native_rows = 0;
                native.coverage = StateSourceCoverage::collected(scenario.source.source.clone(), 0);
            }
            _ => (),
        }
        scenario.rebind_frame();
        scenario.rebind_page();
        let update = observe_diagnostic_later_read(
            &scenario.page_source,
            &scenario.page_ref.capture_ref(),
            &[DiagnosticOriginalRow { reference: &scenario.page_ref, record: &scenario.page_record() }],
            &scenario.frame(missing != "partial-read"),
            None,
            "2026-11-13T10:02:00Z",
            None,
        )
        .unwrap();
        assert!(update.revisions.is_empty(), "{missing}");
        assert!(update.checkpoint.episodes.is_empty(), "{missing}");
        assert!(update.focuses.is_empty(), "{missing}");
        assert!(scenario.page.task_wait.is_some(), "the positive raw task remains independently inspectable");
    }
}

#[test]
fn a_task_point_needs_the_original_activity_scope_and_an_independent_page_capture() {
    let update = observe(&Scenario::new(), None).unwrap();
    let original = &update.checkpoint.episodes[0];
    assert!(original.is_valid());

    for same_capture in [false, true] {
        let mut changed = original.clone();
        let DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { parent, page, .. })) =
            &mut changed.signal
        else {
            panic!()
        };
        if same_capture {
            parent.capture = page.capture.clone();
            parent.batch_id = culprit_protocol::batch_id(&parent.capture.observation_id, parent.stream).unwrap();
        } else {
            parent.source_scope_id = digest(b"a-different-activity-frame");
        }
        assert!(parent.is_valid());
        changed.id = changed.expected_id().unwrap();
        assert_ne!(changed.id, original.id);
        assert!(!changed.is_valid(), "same_capture={same_capture}");
    }
}

#[test]
fn exact_page_payload_and_original_task_statement_member_and_role_are_not_replaceable() {
    let scenario = Scenario::new();
    let update = observe(&scenario, None).unwrap();
    let episode = &update.checkpoint.episodes[0];
    let DiagnosticFocus::Engine(EngineFocus::Mssql(crate::telemetry::MssqlDiagnosticFocus::PageTaskHolders { focus })) =
        &update.focuses[0].1
    else {
        panic!()
    };
    for field in [
        "parent",
        "page",
        "session-generation",
        "request-generation",
        "statement",
        "task",
        "resource",
        "member",
        "epoch",
        "role",
    ] {
        let mut other = (**focus).clone();
        match field {
            "parent" => other.participant.parent.payload_sha256 = digest(b"another-parent").into(),
            "page" => other.page.payload_sha256 = digest(b"another-page").into(),
            "session-generation" => other.participant.original.key.session.generation = "another-login".into(),
            "request-generation" => {
                other.participant.original.key.request.as_mut().unwrap().generation = "another-request".into()
            }
            "statement" => {
                other.participant.statement_identity = Some(NativeIdentity::new("another-statement"));
            }
            "task" => other.task.execution_context_id += 1,
            "resource" => other.task.resource.native.id = "5:1:43".into(),
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut other.participant.partition
                else {
                    panic!()
                };
                member.native.id = "another-member".into();
            }
            "epoch" => other.participant.epoch = Some("another-process".into()),
            _ => other.participant.database_writable = Some(false),
        }
        assert!(!episode.matches_page_task_holder_focus(&other), "{field}");
    }
    let mut tampered = Scenario::new();
    tampered.page.task_wait.as_mut().unwrap().wait_duration_ms = Some(culprit_model::Counter::new(1001));
    assert!(observe(&tampered, Some(&update.checkpoint)).is_err());
}

/// No poll shows the task. But once its request is gone, nothing of it goes on, and only a complete poll can say that.
#[test]
fn a_task_point_ends_with_its_request_and_is_uncertain_until_a_complete_poll_says_so() {
    let scenario = Scenario::new();
    let opened = observe(&scenario, None).unwrap().checkpoint;
    let task = &opened.episodes[0];
    let kept = |update: &DiagnosticObservationUpdate| {
        update.checkpoint.episodes.iter().find(|episode| episode.id == task.id).cloned()
    };
    let part = poll(&scenario, 1, (&[], false), &opened);
    let missed = kept(&part).unwrap();
    assert_eq!(missed.lifecycle, DiagnosticLifecycle::Uncertain);
    assert_eq!(missed.unseen_end.as_ref().map(|unseen| &unseen.why), Some(&ReadLacks::Part));

    let runs = poll(&scenario, 2, (&scenario.rows, true), &part.checkpoint);
    let waits = kept(&runs).unwrap();
    assert_eq!((waits.lifecycle, &waits.unseen_end), (DiagnosticLifecycle::Uncertain, &None));
    assert_eq!((&waits.latest, &waits.last_seen_at), (&task.latest, &task.last_seen_at), "the poll can't see the task");
    assert_eq!((waits.analysis, &waits.issue), (task.analysis, &task.issue));

    let gone = poll(&scenario, 3, (&[], true), &runs.checkpoint);
    let ended = &gone.revisions.iter().find(|revision| revision.episode.id == task.id).unwrap().episode;
    assert!(ended.is_valid());
    assert_eq!(kept(&gone).as_ref(), Some(ended), "its question can be in the queue");
    assert_eq!((ended.lifecycle, &ended.last_seen_at), (DiagnosticLifecycle::Resolved, &task.last_seen_at));
    let capture = gone.checkpoint.input.clone();
    assert_eq!(ended.recovery, Some(DiagnosticRecoveryProof::CompleteScope { capture }));
    assert_eq!((ended.analysis, &ended.issue), (task.analysis, &task.issue), "the server can still answer it");
    let later = poll(&scenario, 4, (&[], true), &gone.checkpoint);
    assert_eq!((later.revisions.len(), kept(&later).as_ref()), (0, Some(ended)));

    for reference in [&scenario.page_ref, &scenario.refs[0]] {
        let mut forged = ended.clone();
        forged.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture: reference.capture_ref() });
        assert!(!forged.is_valid(), "what showed the trouble can't prove its end");
    }
}

#[test]
fn task_admission_preserves_the_independent_coordinator_question_and_never_reuses_its_completion() {
    let mut scenario = Scenario::new();
    let wait = scenario.rows[0].wait.as_mut().unwrap();
    wait.native_type = Some("PAGELATCH_SH".into());
    wait.identified_resources = vec![ObservedWaitResource {
        kind: WaitResourceKind::MemoryPage,
        native: NativeIdentity::new("5:1:42").qualified("source", "sys.dm_exec_requests.wait_resource"),
    }];
    scenario.page.request = scenario.rows[0].clone();
    scenario.rebind_frame();
    scenario.rebind_page();
    let rows = scenario
        .rows
        .iter()
        .zip(&scenario.refs)
        .map(|(observation, reference)| DiagnosticActivityRow { reference, observation })
        .collect::<Vec<_>>();
    let coordinator = observe_diagnostic_activity(
        &scenario.source,
        &scenario.refs[0].capture_ref(),
        &rows,
        None,
        &ActivityPolicy::default(),
        "2026-11-13T10:02:00Z",
    )
    .unwrap();
    assert!(coordinator.checkpoint.episodes.iter().any(|episode| matches!(
        episode.signal,
        DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageWait { .. }))
    )));
    let next = observe(&scenario, Some(&coordinator.checkpoint)).unwrap();
    assert_eq!(next.checkpoint.episodes.len(), coordinator.checkpoint.episodes.len() + 1);
    assert!(coordinator.checkpoint.episodes.iter().all(|episode| next.checkpoint.episodes.contains(episode)));
    let task = next
        .checkpoint
        .episodes
        .iter()
        .find(|episode| {
            matches!(
                episode.signal,
                DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { .. }))
            )
        })
        .unwrap();
    assert_eq!(task.analysis, DiagnosticAnalysisStatus::Pending);
    assert!(task.report.is_none());
    for (_, coordinator_focus) in &coordinator.focuses {
        assert!(!task.matches_focus(coordinator_focus));
    }
}

#[test]
fn task_revisions_require_both_original_prerequisites_even_before_any_investigation() {
    let scenario = Scenario::new();
    let update = observe(&scenario, None).unwrap();
    let original = &update.revisions[0];
    for reference in [&scenario.refs[0], &scenario.page_ref] {
        let mut missing = original.clone();
        missing.inputs.retain(|input| input != reference);
        missing.id = missing.expected_id().unwrap();
        assert!(!missing.is_valid());
    }
}

/// What a poll saw, and what the server answered about it.
type PollAndAnswer = (fn() -> Scenario, fn() -> Fixture);

/// The same for the incident of a database and for the one that the poll of a whole server opened.
#[test]
fn own_holder_result_finishes_only_the_task_question_and_keeps_all_original_receipts_in_history() {
    let roster = culprit_portable_roster::builtin_roster();
    let polls: [PollAndAnswer; 2] = [(Scenario::new, fixture), (Scenario::of_a_server, fixture_of_a_server)];
    for ((scenario, answer), unavailable) in polls.into_iter().flat_map(|poll| [(poll, false), (poll, true)]) {
        let scenario = scenario();
        let admitted = observe(&scenario, None).unwrap();
        let DiagnosticFocus::Engine(EngineFocus::Mssql(crate::telemetry::MssqlDiagnosticFocus::PageTaskHolders {
            focus,
        })) = &admitted.focuses[0].1
        else {
            panic!()
        };
        let (_, context, mut point) = answer();
        point.focus_key = focus.key().unwrap();
        if unavailable {
            for native in [&mut point.before, &mut point.after] {
                native.holder = MssqlPageTaskHolder {
                    relation: PageTaskHolderRelation::Unavailable,
                    matching_owner_rows: 0,
                    task: None,
                    request: None,
                };
            }
        }
        assert!(focus.accepts_observation(&context, &point));
        let source = CollectionDescription {
            target: context.target.clone(),
            partition: context.partition.clone(),
            source: scenario.page.source.clone(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageTaskHolders)),
                    observed_from: context.observed_from.clone(),
                    observed_until: context.observed_until.clone(),
                    records: 1,
                    sources: vec![StateSourceCoverage::observed(scenario.page.source.clone(), 1, false)],
                },
                crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHoldersScope {
                    focus: focus.clone(),
                    database_writable: context.database_writable,
                }),
            ),
        };
        let capture = CaptureIdentity {
            observation_id: format!("guarded-holder-result-{unavailable}"),
            revision: Some(CaptureRevision {
                outbox_id: "controlled-original-page-fixture".into(),
                owner_epoch: "1".into(),
                sequence: "4".into(),
            }),
        };
        let exported = ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::Operational(crate::Observation::sample(
                source.source.clone(),
                point.key().unwrap(),
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::PageTaskHolders(Box::new(point)),
                )),
            )),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .unwrap();
        let reference =
            DiagnosticEvidenceRef::from_export(&source, &digest(b"actual controlled result manifest"), &exported, 0)
                .unwrap();
        let mut nonzero = reference.clone();
        nonzero.row_ordinal = 1;
        assert!(
            analyze_diagnostic_own_answer(
                &source,
                &nonzero.capture_ref(),
                &[DiagnosticOriginalRow { reference: &nonzero, record: &exported.record }],
                &admitted.checkpoint,
                "2026-11-13T10:02:00Z",
                None,
                None
            )
            .is_err(),
            "a singleton aggregate has exactly its original ordinal zero"
        );
        let update = analyze_diagnostic_own_answer(
            &source,
            &reference.capture_ref(),
            &[DiagnosticOriginalRow { reference: &reference, record: &exported.record }],
            &admitted.checkpoint,
            "2026-11-13T10:02:00Z",
            None,
            None,
        )
        .unwrap();
        let [revision] = update.revisions.as_slice() else { panic!("immutable result history") };
        let episode = &revision.episode;
        assert_eq!(update.checkpoint.episodes, std::slice::from_ref(episode), "only its question is settled");
        let over = poll(&scenario, 3, (&[], true), &update.checkpoint);
        assert!(over.checkpoint.episodes.is_empty(), "nothing is left once its request is gone");
        assert_eq!(over.revisions[0].episode.report, episode.report);
        assert_eq!(
            (over.revisions[0].episode.analysis, &over.revisions[0].episode.issue),
            (episode.analysis, &episode.issue)
        );
        assert_eq!(episode.lifecycle, DiagnosticLifecycle::Uncertain);
        assert_eq!(episode.first_seen_at, admitted.checkpoint.episodes[0].first_seen_at);
        assert_eq!(episode.last_seen_at, admitted.checkpoint.episodes[0].last_seen_at);
        assert!(episode.recovery.is_none());
        assert_eq!(
            episode.analysis,
            if unavailable { DiagnosticAnalysisStatus::Unresolved } else { DiagnosticAnalysisStatus::Analyzed }
        );
        assert!(
            matches!(&episode.report, Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageTaskHolders { observation, page, parent })))
            if observation == &reference && page.as_ref() == &scenario.page_ref && parent.as_ref() == &scenario.refs[0])
        );
        assert!(revision.inputs.contains(&scenario.page_ref));
        assert!(revision.inputs.contains(&scenario.refs[0]));
        assert!(revision.inputs.contains(&reference));
        let rows = [crate::telemetry::DiagnosticOriginalRow { reference: &reference, record: &exported.record }];
        let poll = scenario.frame(true);
        episode.verify_focused_rows(&source, &rows, Some(&poll)).unwrap();
        assert!(episode.verify_focused_rows(&source, &rows, None).is_err(), "the poll shows the task that waited");
        assert!(episode.leads_on_from().is_none(), "the holder is the last question about a task");
        for read in SourceReadQuestion::all() {
            assert!(episode.source_read_focus(read).unwrap().is_none(), "{read:?}");
        }
        let mut wrong = episode.clone();
        wrong.report = Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageWait {
            observation: reference,
            blocking_contexts: vec![],
            after_wait: false,
        })));
        assert!(!wrong.is_valid(), "a holder result cannot satisfy a coordinator or writer question");
    }
}

/// The login may see the task but not what its page is. The wait stays a fact, with the reason why nobody asks further.
#[test]
fn a_task_whose_page_the_login_may_not_see_opens_an_incident_that_names_the_missing_right() {
    use culprit_checks::views::incident_history::ReportedEpisode;
    use culprit_mssql::request_work::page_waits::PageWaitResolution;
    let hidden = |resolution| {
        let mut scenario = Scenario::new();
        let page = &mut scenario.page;
        (page.resolution, page.target, page.statement_identity) = (resolution, None, None);
        (page.plan_identity, page.index_operations) = (None, None);
        (page.before_check, page.after_check) = (None, None);
        scenario.rebind_page();
        assert!(scenario.page.is_valid());
        scenario
    };
    let scenario = hidden(PageWaitResolution::PermissionDenied);
    let update = observe(&scenario, None).unwrap();
    assert!(update.focuses.is_empty(), "there is no page to ask about");
    let [revision] = update.revisions.as_slice() else { panic!("{:?}", update.revisions) };
    let episode = &revision.episode;
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert!(episode.issue.as_ref().unwrap().lacks_permission());
    let DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { task, .. })) =
        &episode.signal
    else {
        panic!("{:?}", episode.signal)
    };
    assert_eq!(Some(&**task), scenario.page.task_wait.as_ref());
    let right = culprit_model::t!("view.page_holders.missing_right");
    let named = |episode: &crate::telemetry::DiagnosticEpisode| {
        episode.native_guidance().signal_reasons.iter().any(|reason| reason.render() == right)
    };
    assert!(named(episode));
    let mut busy = episode.clone();
    busy.issue = None;
    assert!(!named(&busy));

    let (frame, record) = (scenario.frame(true), scenario.page_record());
    // The archive asks the same before it takes the incident.
    let admits = |episode: &crate::telemetry::DiagnosticEpisode| {
        let proven = is_proven(&episode.signal, &frame, Some((&scenario.page_source, &record))).unwrap();
        let fits = episode.verify_new_episode_scope(&scenario.page_source, &record, &scenario.page_ref, Some(&frame));
        assert_eq!(proven, fits.is_ok());
        proven
    };
    assert!(admits(episode));
    let mut other = episode.clone();
    let DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { task, .. })) =
        &mut other.signal
    else {
        panic!()
    };
    task.execution_context_id += 1;
    assert!(!admits(&other), "another task");
    assert_eq!(
        update.checkpoint.episodes,
        std::slice::from_ref(episode),
        "nothing is left to ask, but its request goes on"
    );
    let replay = observe(&scenario, Some(&update.checkpoint)).unwrap();
    assert!(replay.revisions.is_empty(), "the same capture says nothing new");

    for known in [PageWaitResolution::Unavailable, PageWaitResolution::Unsupported] {
        assert!(observe(&hidden(known), None).unwrap().revisions.is_empty(), "{known:?}");
    }
}
