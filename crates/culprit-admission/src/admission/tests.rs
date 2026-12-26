use super::*;
use culprit_protocol::lost_read::{EndsAtLimit, RecordedSession, StatementKind, StatementLimit};
use culprit_protocol::{ConnectionTestKind, RecoveryLabel, RecoveryTransport, ScanRecoveryRoute, SourceAdmissionRoute};
use std::time::Duration;

const FIRST: &str = "0123456789abcdef0123456789abcdef";
const SECOND: &str = "1123456789abcdef0123456789abcdef";

fn saved() -> SourceAdmissionScope {
    SourceAdmissionScope::saved("orders-id")
}

fn target(name: &str, connection_id: &str) -> SavedAdmissionTarget {
    SavedAdmissionTarget {
        route: ScanRecoveryRoute { name: name.into(), connection_id: connection_id.into(), revision: "a".repeat(64) },
        engine: culprit_model::EngineId::from_static("postgres"),
        host: RecoveryLabel::from_configured("db.fixture.invalid"),
        port: Some(5432),
        database: RecoveryLabel::from_configured("fixture"),
        transport: RecoveryTransport::Direct { draft: false },
    }
}

fn saved_start(name: &str) -> SourceAdmissionStart {
    SourceAdmissionStart::Saved { target: target(name, "orders-id"), test: None }
}

#[tokio::test]
async fn dropping_unsettled_work_preserves_debt_and_requires_the_exact_observation() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let guard = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    guard.started(FIRST.into(), saved_start("production")).await.unwrap();
    assert!(guard.started(SECOND.into(), saved_start("another")).await.is_err());
    drop(guard);
    assert!(SourceAdmission::acquire(root.clone(), saved()).await.is_err());
    let pending = SourceAdmission::inspect(root.clone()).await.unwrap();
    assert_eq!(pending.observation_id.as_deref(), Some(FIRST));
    assert_eq!(pending.route.as_ref().and_then(SourceAdmissionRoute::saved_connection), Some("production"));
    assert!(SourceAdmission::acknowledge(root.clone(), SECOND, |_| None).await.is_err());
    assert!(SourceAdmission::inspect(root.clone()).await.unwrap().source_quiescence_required);
    SourceAdmission::acknowledge(root.clone(), FIRST, |_| None).await.unwrap();
    assert!(!SourceAdmission::inspect(root.clone()).await.unwrap().source_quiescence_required);
    assert!(SourceAdmission::acquire(root, saved()).await.is_ok());
}

#[tokio::test]
async fn an_unfinished_record_says_whether_somebody_owns_it() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let unfinished = || async {
        let found = SourceAdmission::unfinished_records(root.clone()).await.unwrap();
        assert!(found.unreadable.is_empty());
        found
            .records
            .into_iter()
            .map(|found| (found.record.status.observation_id.unwrap(), found.owned))
            .collect::<Vec<_>>()
    };
    assert!(!SourceAdmission::is_recorded(root.clone(), saved()).await.unwrap());
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    assert!(unfinished().await.is_empty());
    owner.started(FIRST.into(), saved_start("production")).await.unwrap();
    assert_eq!(unfinished().await, [(FIRST.to_owned(), true)]);
    drop(owner);
    assert_eq!(unfinished().await, [(FIRST.to_owned(), false)]);
    SourceAdmission::acknowledge(root.clone(), FIRST, |_| None).await.unwrap();
    assert!(unfinished().await.is_empty());
    assert!(SourceAdmission::is_recorded(root.clone(), saved()).await.unwrap(), "a quiet record is still a record");
}

#[tokio::test]
async fn a_live_owner_prevents_replacement_and_operator_acknowledgement() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    owner.started(FIRST.into(), saved_start("production")).await.unwrap();
    let busy = SourceAdmission::acquire(root.clone(), saved()).await.err().unwrap();
    assert_eq!(busy.detail, Some(culprit_model::ErrorDetail::SourceAdmissionBusy));
    assert!(SourceAdmission::acknowledge(root.clone(), FIRST, |_| None).await.is_err());
    owner.confirmed_quiet().await.unwrap();
    assert!(SourceAdmission::acquire(root.clone(), saved()).await.is_err());
    drop(owner);
    assert!(SourceAdmission::acquire(root, saved()).await.is_ok());
}

#[tokio::test]
async fn corrupt_or_unsupported_safety_state_never_admits_new_work() {
    let cases = [
        b"".to_vec(),
        b"not-json".to_vec(),
        br#"{"format":1,"work":{"state":"quiet","connection":"unexpected"}}"#.to_vec(),
        serde_json::to_vec(&serde_json::json!({"format":FORMAT,"scope":saved().0,"work":{"state":"quiet","observation_id":"unexpected"}})).unwrap(),
        serde_json::to_vec(&serde_json::json!({"format":FORMAT+1,"scope":saved().0,"work":{"state":"quiet"}})).unwrap(),
        br#"{"format":1,"work":{"state":"started","observation_id":"invalid","connection":"production"}}"#.to_vec(),
        vec![b' '; MAX_STATE_BYTES + 1],
    ];
    for bytes in cases {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("admission");
        drop(SourceAdmission::acquire(root.clone(), saved()).await.unwrap());
        fs::write(saved().directory(&root).join(STATE_FILE), bytes).unwrap();
        assert!(SourceAdmission::acquire(root.clone(), saved()).await.is_err());
        assert!(SourceAdmission::inspect(root).await.is_err());
    }
}

#[tokio::test]
async fn an_unreadable_record_refuses_its_own_connection_and_hides_no_other_one() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let bad = SourceAdmissionScope::saved("bad-id");
    drop(SourceAdmission::acquire(root.clone(), bad.clone()).await.unwrap());
    fs::write(bad.record_file(&root), b"not-json").unwrap();
    let stray = root.join("stray");
    fs::write(&stray, b"").unwrap();
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    owner.started(FIRST.into(), saved_start("production")).await.unwrap();
    drop(owner);

    let found = SourceAdmission::unfinished_records(root.clone()).await.unwrap();
    assert_eq!(found.records.len(), 1);
    let mut expected = vec![
        UnreadableFile { path: bad.record_file(&root), scope: Some(bad.clone()) },
        UnreadableFile { path: stray, scope: None },
    ];
    expected.sort_by(|left, right| left.path.cmp(&right.path));
    assert_eq!(found.unreadable, expected);
    assert!(SourceAdmission::acquire(root.clone(), bad.clone()).await.is_err());
    SourceAdmission::acknowledge(root.clone(), FIRST, |_| None).await.unwrap();
    drop(SourceAdmission::acquire(root.clone(), saved()).await.unwrap());
    // Deleting the file is what an operator can do after a look at the server.
    fs::remove_file(bad.record_file(&root)).unwrap();
    drop(SourceAdmission::acquire(root, bad).await.unwrap());
}

#[tokio::test]
async fn refusing_older_journals_leaves_their_bytes_intact() {
    for (format, work) in [
        (3, serde_json::json!({"state":"quiet"})),
        (4, serde_json::json!({"state":"quiet"})),
        (6, serde_json::json!({"state":"quiet"})),
        (
            4,
            serde_json::json!({"state":"started","observation_id":FIRST,"start":{"kind":"saved","test":null,"target":{
                "route":{"name":"orders","connection_id":"orders-id","revision":"a".repeat(64)},
                "engine":"postgres","host":"db.fixture.invalid","port":5432,"database":"fixture"
            }}}),
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().to_owned();
        let state = saved().directory(&root).join(STATE_FILE);
        fs::create_dir(state.parent().unwrap()).unwrap();
        let bytes = serde_json::to_vec(&serde_json::json!({"format":format,"scope":saved().0,"work":work})).unwrap();
        fs::write(&state, &bytes).unwrap();
        assert!(SourceAdmission::acquire(root.clone(), saved()).await.is_err());
        assert!(SourceAdmission::inspect(root.clone()).await.is_err());
        assert!(SourceAdmission::acknowledge(root, FIRST, |_| None).await.is_err());
        assert_eq!(fs::read(state).unwrap(), bytes);
    }
}

#[tokio::test]
async fn saved_acknowledgement_checks_the_original_revision_under_ownership() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let original = target("orders", "orders-id");
    let mut later = original.clone();
    later.route.revision = "b".repeat(64);
    let different_target =
        SavedAdmissionTarget { host: RecoveryLabel::from_configured("different.fixture.invalid"), ..original.clone() };
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    owner.started(FIRST.into(), SourceAdmissionStart::Saved { target: original.clone(), test: None }).await.unwrap();
    assert!(SourceAdmission::acknowledge_saved_start(root.clone(), &original, FIRST, |_| None).await.is_err());
    drop(owner);
    assert!(SourceAdmission::acknowledge_saved_start(root.clone(), &later, FIRST, |_| None).await.is_err());
    assert!(SourceAdmission::acknowledge_saved_start(root.clone(), &different_target, FIRST, |_| None).await.is_err());
    let record = SourceAdmission::inspect_scope(root.clone(), saved()).await.unwrap();
    assert_eq!(record.original_target.as_ref(), Some(&original));
    assert_eq!(record.status.observation_id.as_deref(), Some(FIRST));
    SourceAdmission::acknowledge_saved_start(root.clone(), &original, FIRST, |_| None).await.unwrap();
    assert!(SourceAdmission::inspect_scope(root, saved()).await.unwrap().original_target.is_none());
}

#[tokio::test]
async fn an_abandoned_temporary_cannot_erase_or_replace_committed_debt() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    owner.started(FIRST.into(), saved_start("production")).await.unwrap();
    drop(owner);
    fs::write(saved().directory(&root).join(format!(".{STATE_FILE}.new")), br#"{"format":1,"work":{"state":"quiet"}}"#)
        .unwrap();
    assert!(SourceAdmission::acquire(root.clone(), saved()).await.is_err());
    assert_eq!(SourceAdmission::inspect(root.clone()).await.unwrap().observation_id.as_deref(), Some(FIRST));
    assert!(SourceAdmission::acknowledge(root.clone(), FIRST, |_| None).await.is_ok());
    assert!(SourceAdmission::acquire(root, saved()).await.is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn dangling_state_symlinks_are_errors_rather_than_missing_state() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    drop(SourceAdmission::acquire(root.clone(), saved()).await.unwrap());
    std::os::unix::fs::symlink(root.join("missing"), saved().directory(&root).join(STATE_FILE)).unwrap();
    assert!(SourceAdmission::acquire(root.clone(), saved()).await.is_err());
    assert!(SourceAdmission::inspect(root).await.is_err());
}

#[tokio::test]
async fn failed_publication_does_not_claim_to_have_settled_work() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    owner.started(FIRST.into(), saved_start("production")).await.unwrap();
    fs::create_dir(saved().directory(&root).join(format!(".{STATE_FILE}.new"))).unwrap();
    assert!(owner.confirmed_quiet().await.is_err());
    assert!(owner.status().await.source_quiescence_required);
    assert!(SourceAdmission::inspect(root).await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn the_gate_stays_closed_until_the_verified_acknowledgement_is_durable() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().to_owned();
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    owner.started(FIRST.into(), saved_start("production")).await.unwrap();
    let gate = Arc::new(SourceGate::default());
    let mut permit = gate.acquire().await.unwrap();
    permit.begin().unwrap();
    drop(permit);
    assert!(SourceAdmission::acknowledge(root.clone(), FIRST, |_| panic!("live owner")).await.is_err());
    drop(owner);
    let abandoned = saved().directory(&root).join(format!(".{STATE_FILE}.new"));
    fs::create_dir(&abandoned).unwrap();
    assert!(SourceAdmission::acknowledge(root.clone(), FIRST, |_| Some(gate.clone())).await.is_err());
    assert!(gate.is_closed());
    assert_eq!(SourceAdmission::inspect(root.clone()).await.unwrap().observation_id.as_deref(), Some(FIRST));
    fs::remove_dir(abandoned).unwrap();
    SourceAdmission::acknowledge(root, FIRST, |_| Some(gate.clone())).await.unwrap();
    assert!(gate.acquire().await.is_ok());
}

#[tokio::test]
async fn unsaved_test_debt_retains_only_its_exact_invocation_route() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let owner = SourceAdmission::acquire(root.clone(), SourceAdmissionScope::unsaved()).await.unwrap();
    let start = SourceAdmissionStart::Draft { invocation_id: FIRST.into() };
    let route = start.association();
    owner.started(FIRST.into(), start).await.unwrap();
    drop(owner);
    let status = SourceAdmission::inspect(root.clone()).await.unwrap();
    assert_eq!(status.route, Some(route));
    assert!(status.route.as_ref().unwrap().saved_connection().is_none());
    assert!(status.source_quiescence_required);
    assert!(SourceAdmission::acknowledge(root.clone(), SECOND, |_| None).await.is_err());
    assert!(SourceAdmission::acquire(root.clone(), SourceAdmissionScope::unsaved()).await.is_err());
    SourceAdmission::acknowledge(root.clone(), FIRST, |_| None).await.unwrap();
    assert!(!SourceAdmission::inspect(root).await.unwrap().source_quiescence_required);
}

#[tokio::test]
async fn contradictory_or_invalid_test_routes_cannot_start_or_replace_the_original_route() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    for route in [
        SourceAdmissionStart::Draft { invocation_id: SECOND.into() },
        saved_start(""),
        SourceAdmissionStart::Saved { target: target("orders", "customers-id"), test: None },
        SourceAdmissionStart::Saved { target: target("orders", "orders-id"), test: Some(ConnectionTestKind::Ssh) },
        SourceAdmissionStart::Saved {
            target: SavedAdmissionTarget {
                host: Some(RecoveryLabel::Named {
                    label: "postgres://reader:fixture-secret@db.fixture.invalid".into(),
                }),
                ..target("orders", "orders-id")
            },
            test: None,
        },
        SourceAdmissionStart::Saved {
            target: target("private\nroute", "orders-id"),
            test: Some(ConnectionTestKind::Ssh),
        },
    ] {
        assert!(owner.started(FIRST.into(), route).await.is_err());
    }
    assert!(!owner.status().await.source_quiescence_required);
    let start = SourceAdmissionStart::Saved {
        target: target("production", "orders-id"),
        test: Some(ConnectionTestKind::Settings),
    };
    let route = start.association();
    owner.started(FIRST.into(), start).await.unwrap();
    assert!(owner.started(SECOND.into(), saved_start("production")).await.is_err());
    drop(owner);
    let retained = SourceAdmission::inspect(root.clone()).await.unwrap();
    assert_eq!(retained.route, Some(route));
    assert_eq!(retained.observation_id.as_deref(), Some(FIRST));
    assert!(retained.source_quiescence_required);
}

#[tokio::test]
async fn route_owners_and_acknowledgements_are_independent() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let other = SourceAdmissionScope::saved("customers-id");
    let orders = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    let customers = SourceAdmission::acquire(root.clone(), other.clone()).await.unwrap();
    orders.started(FIRST.into(), saved_start("orders")).await.unwrap();
    customers
        .started(SECOND.into(), SourceAdmissionStart::Saved { target: target("customers", "customers-id"), test: None })
        .await
        .unwrap();
    drop(orders);
    SourceAdmission::acknowledge(root.clone(), FIRST, |scope| {
        assert_eq!(scope, &saved());
        None
    })
    .await
    .unwrap();
    let busy = SourceAdmission::acquire(root.clone(), other.clone()).await.err().unwrap();
    assert_eq!(busy.detail, Some(culprit_model::ErrorDetail::SourceAdmissionBusy));
    drop(customers);
    assert!(SourceAdmission::acquire(root.clone(), saved()).await.is_ok());
    assert!(SourceAdmission::acquire(root.clone(), other).await.is_err());
    assert_eq!(SourceAdmission::inspect(root).await.unwrap().observation_id.as_deref(), Some(SECOND));
}

#[tokio::test]
async fn a_saved_record_copied_into_another_scope_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let other = SourceAdmissionScope::saved("customers-id");
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    owner.started(FIRST.into(), saved_start("orders")).await.unwrap();
    drop(owner);
    drop(SourceAdmission::acquire(root.clone(), other.clone()).await.unwrap());
    fs::copy(saved().directory(&root).join(STATE_FILE), other.directory(&root).join(STATE_FILE)).unwrap();
    let error = SourceAdmission::acquire(root, other).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::StorageFailed);
}

#[tokio::test]
async fn workspace_wide_lock_or_state_refuses_before_creating_a_route_journal() {
    for (name, bytes) in [
        (LOCK_FILE, b"".as_slice()),
        (STATE_FILE, br#"{"format":2,"work":{"state":"started"}}"#.as_slice()),
        (".state.json.new", b"unpublished previous layout".as_slice()),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("admission");
        create_directory(&root).unwrap();
        let artifact = root.join(name);
        fs::write(&artifact, bytes).unwrap();
        // A planted lock has to be a private file. Culprit creates owner locks at 0600, and own_file refuses
        // anything group- or world-readable. The bytes and the unsupported-layout refusal stay the same.
        #[cfg(unix)]
        if name == LOCK_FILE {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&artifact, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let _previous_owner = (name == LOCK_FILE).then(|| durable_fs::own_file(&artifact).ok().expect("old owner"));

        assert!(SourceAdmission::inspect_scope(root.clone(), saved()).await.is_err());
        assert!(SourceAdmission::pending_records(root.clone()).await.is_err());
        assert!(
            SourceAdmission::acknowledge_saved_start(root.clone(), &target("orders", "orders-id"), FIRST, |_| { None })
                .await
                .is_err()
        );
        let error = SourceAdmission::acquire(root.clone(), saved()).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::StorageFailed);
        assert_eq!(error.hint.as_deref(), Some(culprit_model::t!("collection.admission.unsupported_layout").as_str()));
        assert!(!saved().directory(&root).exists());
        drop(_previous_owner);
        assert_eq!(fs::read(artifact).unwrap(), bytes);
    }
}

fn session(name: &str) -> RecordedSession {
    RecordedSession::new(name.into()).unwrap()
}

#[tokio::test]
async fn a_killed_collector_leaves_the_sessions_that_it_may_have_read_on() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let saved = || async {
        let (_, sessions) = SourceAdmission::lost_sessions(root.clone(), FIRST).await.unwrap().unwrap();
        let known = sessions.known.iter().map(|session| session.as_str().to_owned()).collect::<Vec<_>>();
        (sessions.opening, known, sessions.unnamed)
    };
    let owner = SourceAdmission::acquire(root.clone(), self::saved()).await.unwrap();
    let journal = owner.started_on(FIRST.into(), saved_start("production"), vec![], Default::default()).await.unwrap();
    // Every state is what a kill at that moment leaves behind.
    assert_eq!(saved().await, (1, vec![], false));
    journal.opening().await.unwrap();
    assert_eq!(saved().await, (1, vec![], false), "the record said so before");
    assert!(!journal.names(&session("51")));
    journal.opened(Some(session("51"))).await.unwrap();
    assert_eq!(saved().await, (0, vec!["51".into()], false));
    assert!(journal.names(&session("51")));
    journal.opening().await.unwrap();
    assert_eq!(saved().await, (1, vec!["51".into()], false));
    journal.opened(None).await.unwrap();
    assert_eq!(saved().await, (0, vec!["51".into()], true), "this engine gives its sessions no name");

    drop(owner);
    assert!(journal.opening().await.is_err() && journal.opened(Some(session("52"))).await.is_err());
    let target = target("production", "orders-id");
    let asked = RecordedSessions { opening: 1, known: vec![session("60")], ..Default::default() };
    SourceAdmission::set_lost_sessions(root.clone(), &target, FIRST, &asked).await.unwrap();
    assert_eq!(saved().await, (1, vec!["60".into()], false));
    assert!(SourceAdmission::set_lost_sessions(root.clone(), &target, SECOND, &asked).await.is_err());

    // Each question writes to the record. The read is as old as before.
    let file = self::saved().record_file(&root);
    let mut record = serde_json::from_slice::<serde_json::Value>(&fs::read(&file).unwrap()).unwrap();
    record["work"]["since"] = 5.into();
    fs::write(&file, record.to_string()).unwrap();
    SourceAdmission::set_lost_sessions(root.clone(), &target, FIRST, &asked).await.unwrap();
    assert_eq!(SourceAdmission::pending_records(root).await.unwrap()[0].recorded_at_unix_seconds, Some(5));
}

#[tokio::test]
async fn a_read_knows_how_long_it_has_waited_for_its_record_also_during_a_write() {
    let directory = tempfile::tempdir().unwrap();
    let owner = SourceAdmission::acquire(directory.path().join("admission"), saved()).await.unwrap();
    let journal = owner.started_on(FIRST.into(), saved_start("production"), vec![], Default::default()).await.unwrap();
    assert!(journal.waited().is_zero(), "its own start isn't part of the read");
    let write = Duration::from_millis(100);
    crate::disk::slow::becomes(crate::disk::slow::Disk { write, ..Default::default() });
    let began = tokio::time::Instant::now();
    let halfway = async {
        tokio::time::sleep(write / 2).await;
        journal.waited()
    };
    // Two writes at the same time count once.
    let (first, second, halfway) = tokio::join!(journal.opened(None), journal.opened(Some(session("51"))), halfway);
    crate::disk::slow::becomes(Default::default());
    first.and(second).unwrap();
    let (waited, elapsed) = (journal.waited(), began.elapsed());
    assert!(halfway > write / 4 && halfway < waited, "{halfway:?}, {waited:?}");
    assert!(waited >= write && waited <= elapsed, "{waited:?} of {elapsed:?}");
    tokio::time::sleep(write).await;
    assert_eq!(journal.waited(), waited, "it isn't waiting any more");
}

#[tokio::test]
async fn a_read_on_an_open_session_is_written_down_once() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let owner = SourceAdmission::acquire(root.clone(), self::saved()).await.unwrap();
    let journal = owner
        .started_on(FIRST.into(), saved_start("production"), vec![session("51")], Default::default())
        .await
        .unwrap();
    assert!(journal.names(&session("51")));
    let (_, sessions) = SourceAdmission::lost_sessions(root.clone(), FIRST).await.unwrap().unwrap();
    assert_eq!(sessions, RecordedSessions { known: vec![session("51")], ..Default::default() });

    // What an operation that writes nothing down leaves behind can't be asked about.
    owner.confirmed_quiet().await.unwrap();
    owner.started(SECOND.into(), saved_start("production")).await.unwrap();
    let (_, sessions) = SourceAdmission::lost_sessions(root, SECOND).await.unwrap().unwrap();
    assert_eq!(sessions, RecordedSessions::unnamed());
}

#[tokio::test]
async fn a_read_in_this_process_keeps_its_record_locked_after_the_operation() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    let journal = owner.started_on(FIRST.into(), saved_start("production"), vec![], Default::default()).await.unwrap();
    let read = journal.lock().expect("the operation is running");
    drop(owner);
    let owned = async || SourceAdmission::unfinished_records(root.clone()).await.unwrap().records[0].owned;
    assert!(owned().await);
    let target = target("production", "orders-id");
    let change = async || SourceAdmission::set_lost_sessions(root.clone(), &target, FIRST, &Default::default()).await;
    let busy = change().await.unwrap_err();
    assert_eq!(busy.detail, Some(culprit_model::ErrorDetail::SourceAdmissionBusy));
    drop(read);
    assert!(!owned().await);
    change().await.unwrap();
    assert!(journal.lock().is_none(), "nothing starts for an operation that is over");
}

fn limited(id: u64, ends: EndsAtLimit) -> RecordedSession {
    let limit = StatementLimit { session: id, ends, statement_ms: 20_000, sending_ms: 0 };
    session(&id.to_string()).with_limit(Some(limit))
}

/// What the next login leaves of the limit that its session confirmed.
fn confirmed(logins: &EqualLogins, id: u64) -> bool {
    logins.confirm(Some(limited(id, EndsAtLimit::All))).unwrap().limit().is_some()
}

#[test]
fn a_limit_counts_only_after_three_different_logins_in_a_row_without_a_proxy() {
    let logins = EqualLogins::default();
    assert_eq!([7, 8, 9, 10].map(|id| confirmed(&logins, id)), [false, false, true, true]);
    // The login was answered with another ID, so a proxy stands in between and the others were chance.
    assert_eq!(logins.confirm(None), None);
    assert_eq!([11, 12, 13].map(|id| confirmed(&logins, id)), [false, false, true]);

    // A proxy that always answers with the same ID says nothing new.
    let same = EqualLogins::default();
    assert_eq!([7, 7, 7, 8, 7, 9].map(|id| confirmed(&same, id)), [false, false, false, false, false, true]);
}

#[test]
fn a_session_without_a_limit_neither_counts_nor_interrupts_the_count() {
    let logins = EqualLogins::default();
    assert_eq!([7, 8].map(|id| confirmed(&logins, id)), [false, false]);
    assert_eq!(logins.confirm(Some(session("51"))), Some(session("51")));
    assert!(confirmed(&logins, 9));
}

#[tokio::test]
async fn the_limit_and_the_kind_of_statement_are_saved_before_the_read() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let logins = Arc::new(EqualLogins::default());
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    let longest = async || {
        let unfinished = SourceAdmission::unfinished_records(root.clone()).await.unwrap();
        unfinished.records[0].sessions.longest_statement().map(|longest| longest.as_secs())
    };
    let written = || fs::metadata(saved().record_file(&root)).unwrap().modified().unwrap();
    for (id, limit_counts) in [(1, false), (2, false), (3, true)] {
        let journal = owner.started_on(FIRST.into(), saved_start("production"), vec![], logins.clone()).await.unwrap();
        journal.opening().await.unwrap();
        journal.opened(Some(limited(id, EndsAtLimit::Select))).await.unwrap();
        assert_eq!(longest().await, None, "nobody has said yet what is sent");
        let name = session(&id.to_string());
        journal.sending(&name, StatementKind::Select).await.unwrap();
        assert_eq!(longest().await, limit_counts.then_some(20), "login {id}");
        let before = written();
        journal.sending(&name, StatementKind::Select).await.unwrap();
        assert_eq!(written(), before, "the record says so already");
        journal.sending(&name, StatementKind::Other).await.unwrap();
        assert_eq!(longest().await, None);
        owner.confirmed_quiet().await.unwrap();
        assert!(!limit_counts || journal.sending(&name, StatementKind::Select).await.is_err(), "the operation is over");
    }
}

/// Nothing can run on it, so nobody has to ask about it, and what the server confirmed for the other sessions counts.
#[tokio::test]
async fn a_connection_that_sent_nothing_leaves_the_record() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("admission");
    let logins = Arc::new(EqualLogins::default());
    assert_eq!([1, 2].map(|id| confirmed(&logins, id)), [false, false]);
    let owner = SourceAdmission::acquire(root.clone(), saved()).await.unwrap();
    let record = async || SourceAdmission::unfinished_records(root.clone()).await.unwrap().records.remove(0).sessions;

    let journal = owner.started_on(FIRST.into(), saved_start("production"), vec![], logins.clone()).await.unwrap();
    journal.opening().await.unwrap();
    assert_eq!(record().await.opening, 1);
    journal.nothing_sent().await;
    assert_eq!(record().await, RecordedSessions::default());
    owner.confirmed_quiet().await.unwrap();

    let journal = owner.started_on(FIRST.into(), saved_start("production"), vec![], logins).await.unwrap();
    journal.opening().await.unwrap();
    journal.opened(Some(limited(3, EndsAtLimit::All))).await.unwrap();
    let alone = record().await;
    assert!(alone.longest_statement().is_some(), "this session ends by time");
    journal.opening().await.unwrap();
    assert_eq!(record().await.longest_statement(), None, "a statement may run on the one that is set up");
    journal.nothing_sent().await;
    assert_eq!(record().await, alone);
}
