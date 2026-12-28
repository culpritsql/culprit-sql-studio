use super::shared::seal;
use super::*;
use crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticFocus;
use crate::capture_fixtures::page_task_holders::PageTaskHolderCase;
use crate::capture_fixtures::page_task_holders::page_task_holder_fixture;
use culprit_core::telemetry::{EngineFocus, plan_from_later_row};
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, plan::digest};
use culprit_mssql::request_work::page_waits::capture::{AskedRequests, MAX_ASKED_REQUESTS, can_be_asked};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, DiagnosticCaptureRef, NativeReadContext,
    OutboxLimits, SourcePartition, SourceWorkState, activity::MAX_ACTIVITY_FRAME_OBSERVATIONS,
};

fn request(
    activity: DiagnosticCaptureRef,
    original_context: NativeReadContext,
    original_requests: AskedRequests,
) -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: crate::capture_fixtures::mssql_test_ext::page_wait_tasks_selection(
            activity,
            Box::new(original_context),
            original_requests,
        ),
        budget: Default::default(),
    }
}
fn original(files: &mut Files, missing: Option<&str>) -> DiagnosticInput {
    let mut fixture = page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth);
    if let Some(missing) = missing {
        let SourceObservation::Activity { snapshot: native, .. } = &mut fixture.activity_source.observation else {
            panic!()
        };
        if missing == "role" {
            native.database_writable = None;
        } else {
            let SourcePartition::InstanceLocal { member, epoch } = &mut fixture.activity_source.partition else {
                panic!()
            };
            *member = None;
            *epoch = None;
            native.epoch = None;
            native.coverage =
                StateSourceCoverage::observed(fixture.activity_source.source.clone(), native.observations, false);
        }
    }
    let capture = seal(
        files,
        CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_activity(),
            budget: Default::default(),
        },
        fixture.activity_source,
        fixture.activity_rows,
        None,
    );
    files.diagnostic_input(&capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap()
}

#[test]
fn paired_population_authenticates_actual_original_manifest_and_native_scope_before_reserving_or_dispatching() {
    for missing in ["manifest", "role", "owner"] {
        let root = tempfile::tempdir().unwrap();
        let mut files = Files::create(
            crate::collector::capture::test_capture_admission(),
            &root.path().join("outbox"),
            OutboxLimits::default(),
        )
        .unwrap();
        let input = original(&mut files, (missing != "manifest").then_some(missing));
        let mut reference = input.parent.clone();
        if missing == "manifest" {
            reference.manifest_sha256 = digest(b"not-original").into();
        }
        let before = files.journal.ids().unwrap();
        let error = match files.reserve(
            "fixture",
            &request(
                reference,
                input.activity_frame().unwrap().context().clone(),
                MssqlDiagnosticFocus::page_wait_task_requests(&input.activity_frame().unwrap())
                    .unwrap()
                    .longest_waits(),
            ),
        ) {
            Err(error) => error,
            Ok(_) => panic!("unproven original cannot start paired native work"),
        };
        assert_eq!(files.journal.ids().unwrap(), before, "{missing}: no native reservation was installed");
        if missing != "manifest" {
            assert_eq!(error.detail, Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
        }
    }
}

#[test]
fn paired_population_pins_its_original_before_native_start_and_keeps_the_pin_for_unconfirmed_work_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files =
        Files::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let input = original(&mut files, None);
    let request = request(
        input.parent.clone(),
        input.activity_frame().unwrap().context().clone(),
        MssqlDiagnosticFocus::page_wait_task_requests(&input.activity_frame().unwrap()).unwrap().longest_waits(),
    );
    let reservation = files.reserve("fixture", &request).unwrap();
    let capture = reservation.entry.identity.clone();
    let owner = format!("focus:{}", capture.observation_id);
    let pinned: Vec<String> = {
        let mut query =
            files.journal.test_conn().prepare("SELECT observation_id FROM diagnostic_pins WHERE owner=?1").unwrap();
        query.query_map([&owner], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
    };
    assert_eq!(pinned.as_slice(), std::slice::from_ref(&input.parent.capture.observation_id));
    assert_eq!(reservation.entry.source_work, SourceWorkState::NotStarted);
    let writer =
        crate::collector::record_verification::create(&reservation.directory, request, capture.clone(), None).unwrap();
    files.journal.source_work(&reservation.entry, SourceWorkState::Active).unwrap();
    files.journal.source_work(&reservation.entry, SourceWorkState::Unconfirmed).unwrap();
    drop(writer);
    drop(reservation);
    drop(files);
    let mut reopened = Files::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    reopened.recover().unwrap();
    assert!(super::focus::pin(&reopened, &owner));
    assert_eq!(reopened.journal.capture(&capture.observation_id).unwrap().source_work, SourceWorkState::Unconfirmed);
}

/// The answer about the tasks of a whole poll doesn't tell which question it was for. If the archive has it without that
/// question, only the answer itself names the poll that its diagnosis needs.
#[test]
fn an_answer_about_a_whole_poll_that_comes_back_without_its_question_keeps_that_poll() {
    let root = tempfile::tempdir().unwrap();
    let admission = crate::collector::capture::test_capture_admission;
    let mut files = Files::create(admission(), &root.path().join("outbox"), OutboxLimits::default()).unwrap();
    let poll = original(&mut files, None);
    let answer = answer_about_the_tasks(&mut files, &poll);
    assert!(answer.investigation.is_none() && answer.source.diagnostic_focus().is_none());

    let store_id = digest(b"archive");
    let path = root.path().join("cold");
    let mut cold = Files::create_remote(admission(), &path, OutboxLimits::default(), &store_id).unwrap();
    cold.recover().unwrap();
    let rows = answer.rows.iter().map(|row| (row.reference.row_ordinal, row.row.clone())).collect();
    let (parent, source) = (answer.parent.clone(), answer.source.clone());
    let restored = RestoredInput { store_id, parent, source, investigation: None, connection: "fixture".into(), rows };
    cold.restore_diagnostic_input(restored).unwrap();
    let kept = |owner: String| -> Vec<String> {
        let conn = cold.journal.test_conn();
        let mut query = conn.prepare("SELECT observation_id FROM diagnostic_pins WHERE owner=?1").unwrap();
        query.query_map([&owner], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
    };
    assert_eq!(kept(format!("focus:{}", answer.parent.capture.observation_id)), [poll.parent.capture.observation_id]);
}

/// The page read that a poll was followed by, without the question that asked for it.
fn answer_about_the_tasks(files: &mut Files, poll: &DiagnosticInput) -> DiagnosticInput {
    let mut fixture = page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth);
    let SourceObservation::Snapshot {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::mssql_test_ext::MssqlFact::PageWaitTargetsScope { original_activity, .. },
            )),
        ..
    } = &mut fixture.page_source.observation
    else {
        panic!()
    };
    *original_activity = Some(poll.parent.clone());
    let frame = poll.activity_frame().unwrap();
    let asked = MssqlDiagnosticFocus::page_wait_task_requests(&frame).unwrap().longest_waits();
    let request = request(poll.parent.clone(), frame.context().clone(), asked);
    let page = seal(files, request, fixture.page_source, fixture.page_rows, None);
    files.diagnostic_input(&page.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap()
}

#[test]
fn holder_native_reservation_pins_both_exact_original_captures_and_rejects_a_substituted_page_receipt() {
    let root = tempfile::tempdir().unwrap();
    let mut files = Files::create(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits::default(),
    )
    .unwrap();
    let input = original(&mut files, None);
    let page = answer_about_the_tasks(&mut files, &input);
    let DiagnosticFocusPlan::Ready(question) = plan_from_later_row(
        &page.source,
        &page.rows[0].row.record,
        &page.rows[0].reference,
        &input.activity_frame().unwrap(),
    )
    .unwrap() else {
        panic!()
    };
    let DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::PageTaskHolders { focus })) = *question else {
        panic!()
    };
    let mut forged = focus.clone();
    forged.page.payload_sha256 = digest(b"substituted-page").into();
    let before = files.journal.ids().unwrap();
    assert!(
        files
            .reserve(
                "fixture",
                &CollectionRequest {
                    subject: CollectionSubject::Database,
                    selection: crate::capture_fixtures::mssql_test_ext::page_task_holders_selection(forged),
                    budget: Default::default()
                }
            )
            .is_err()
    );
    assert_eq!(files.journal.ids().unwrap(), before);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: crate::capture_fixtures::mssql_test_ext::page_task_holders_selection(focus),
        budget: Default::default(),
    };
    let reservation = files.reserve("fixture", &request).unwrap();
    let identity = reservation.entry.identity.clone();
    let owner = format!("focus:{}", identity.observation_id);
    let pinned: std::collections::BTreeSet<String> = {
        let mut query =
            files.journal.test_conn().prepare("SELECT observation_id FROM diagnostic_pins WHERE owner=?1").unwrap();
        query.query_map([&owner], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
    };
    assert_eq!(
        pinned,
        std::collections::BTreeSet::from([input.parent.capture.observation_id, page.parent.capture.observation_id])
    );
    // A read that ends without an answer needs them no longer.
    let writer =
        crate::collector::record_verification::create(&reservation.directory, request, identity, None).unwrap();
    assert!(matches!(writer.finish(0).unwrap().status, CollectionStatus::Incomplete(_)));
    files.finish(reservation).unwrap();
    assert!(!super::focus::pin(&files, &owner));
}

#[test]
fn paired_population_cannot_substitute_original_context_even_when_every_field_is_structurally_valid() {
    let root = tempfile::tempdir().unwrap();
    let mut files = Files::create(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits::default(),
    )
    .unwrap();
    let input = original(&mut files, None);
    let context = input.activity_frame().unwrap().context().clone();
    for field in ["target", "member", "epoch", "role", "from", "until"] {
        let mut changed = context.clone();
        match field {
            "target" => {
                let CollectionTarget::Database(database) = &mut changed.target else { panic!() };
                database.database = "foreign-database".into();
            }
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut changed.partition else {
                    panic!()
                };
                member.native.id = "later-member".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition else { panic!() };
                *epoch = Some("later-native-epoch".into());
            }
            "role" => changed.database_writable = Some(false),
            "from" => changed.observed_from = "2020-01-01T00:00:00Z".into(),
            _ => changed.observed_until = "2030-01-01T00:00:00Z".into(),
        }
        let request = request(
            input.parent.clone(),
            changed,
            MssqlDiagnosticFocus::page_wait_task_requests(&input.activity_frame().unwrap()).unwrap().longest_waits(),
        );
        request.validate().unwrap();
        let before = files.journal.ids().unwrap();
        assert!(files.reserve("fixture", &request).is_err(), "{field}");
        assert_eq!(files.journal.ids().unwrap(), before, "{field}: no reservation/native owner");
    }
}

#[test]
fn paired_reservation_rejects_omitted_injected_or_changed_original_requests_before_creating_native_work() {
    let root = tempfile::tempdir().unwrap();
    let mut files = Files::create(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits::default(),
    )
    .unwrap();
    let input = original(&mut files, None);
    let frame = input.activity_frame().unwrap();
    let expected = MssqlDiagnosticFocus::page_wait_task_requests(&frame).unwrap().longest_waits();
    assert!(expected.named.len() > 1, "the authentic original fixture includes multiple requests");
    for change in ["omitted", "injected", "token", "generation"] {
        let mut requests = expected.clone();
        match change {
            "omitted" => {
                requests.named.pop();
            }
            "injected" => {
                let mut extra = requests.named[0].clone();
                extra.key.session.id = "999".into();
                requests.named.push(extra);
            }
            "token" => requests.named[0].statement_identity.id = "other-native-statement".into(),
            _ => requests.named[0].key.session.generation = "other-native-generation".into(),
        }
        requests.named.sort_by(|left, right| left.key.cmp(&right.key));
        assert!(can_be_asked(&requests), "{change}: structurally valid is not authenticated");
        let before = files.journal.ids().unwrap();
        let request = request(input.parent.clone(), frame.context().clone(), requests);
        assert!(files.reserve("fixture", &request).is_err(), "{change}");
        assert_eq!(files.journal.ids().unwrap(), before, "{change}: no native reservation");
    }
    let accepted = request(input.parent.clone(), frame.context().clone(), expected);
    assert!(files.reserve("fixture", &accepted).is_ok());
}

#[test]
fn a_question_about_a_poll_with_too_many_requests_names_the_ones_that_waited_longest() {
    let root = tempfile::tempdir().unwrap();
    let mut files = Files::create(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        OutboxLimits::default(),
    )
    .unwrap();
    let fixture = page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth);
    let mut source = fixture.activity_source;
    let TelemetryRecord::Activity(actor) = &fixture.activity_rows[0] else { panic!() };
    // One ordinary page of a poll can have so many requests.
    let original_rows = CollectionBudget::default().page_rows as usize;
    assert!(original_rows <= MAX_ACTIVITY_FRAME_OBSERVATIONS);
    let rows = (1..=original_rows)
        .map(|index| {
            let mut actor = actor.as_ref().clone();
            actor.key.session.id = (1000 + index).to_string();
            actor.wait.as_mut().unwrap().elapsed_ms = Some(culprit_model::Counter::new(index as u64));
            actor.statement_identity = Some(
                culprit_mssql_portable::Handle::from(format!("{index:0128X}"))
                    .identity("sys.dm_exec_requests.sql_handle")
                    .qualified("database_id", "7")
                    .qualified("statement_start_offset", "0")
                    .qualified("statement_end_offset", "-1"),
            );
            TelemetryRecord::from(actor)
        })
        .collect::<Vec<_>>();
    let SourceObservation::Activity { snapshot: native, .. } = &mut source.observation else { panic!() };
    native.observations = rows.len() as u32;
    native.native_rows = rows.len() as u32;
    native.coverage.records = rows.len() as u32;
    let parent = seal(
        &mut files,
        CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_activity(),
            budget: Default::default(),
        },
        source,
        rows,
        None,
    );
    let input = files.diagnostic_input(&parent.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
    let frame = input.activity_frame().unwrap();
    let requests = MssqlDiagnosticFocus::page_wait_task_requests(&frame).unwrap();
    // The incident is about the request that has waited shortest of all.
    let own = &input.rows.iter().min_by_key(|row| row.reference.row_ordinal).unwrap().row.record;
    let TelemetryRecord::Activity(own) = own else { panic!() };
    let asked = requests.asked_about(&own.key);
    assert_eq!(asked.named.len(), MAX_ASKED_REQUESTS);
    assert_eq!(asked.left_out as usize, original_rows - MAX_ASKED_REQUESTS);
    let first_named = original_rows - (MAX_ASKED_REQUESTS - 1);
    let sessions = asked.named.iter().map(|request| request.key.session.id.parse::<usize>().unwrap());
    let longest = (first_named + 1..=original_rows).map(|index| 1000 + index);
    assert_eq!(sessions.collect::<Vec<_>>(), std::iter::once(1001).chain(longest).collect::<Vec<_>>());

    let mut silent = asked.clone();
    silent.left_out = 0;
    let mut chosen = asked.clone();
    chosen.named[1].key.session.id = "1002".into();
    for (refused, why) in [(silent, "the count is part of the question"), (chosen, "another one waited longer")] {
        let request = request(input.parent.clone(), frame.context().clone(), refused);
        assert!(files.reserve("fixture", &request).is_err(), "{why}");
    }
    let request = request(input.parent.clone(), frame.context().clone(), asked);
    assert!(serde_json::to_vec(&request).unwrap().len() < crate::collector::outbox::MAX_REQUEST_BYTES);
    assert!(files.reserve("fixture", &request).is_ok());
    assert_eq!(
        files.diagnostic_input(&parent.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap().rows.len(),
        original_rows
    );
}
