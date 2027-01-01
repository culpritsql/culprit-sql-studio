//! What a new server process says about an incident: what lived in the process before is over, what is on the disks goes on.
use super::*;
use crate::{
    CollectionTarget, SourcePartition,
    blocking::{CaseLink, KnownBy},
    diagnostic_revision::HistoryOf,
    replication_pressure::ReplicationPressurePoint,
    source_read::tests::{
        at,
        episode::{Episode, Never, REQUEST, Signal, evidence},
        incident,
    },
};
use culprit_model::{Counter, Digest, NativeIdentity, SharedResourceIdentity, SharedResourceKind};

/// One member of the database, in the run with this name.
fn run(member: Option<&str>, epoch: &str) -> DiagnosticScope<Never> {
    let scope = incident(Signal::Waits).scope;
    let member = member.map(|member| SharedResourceIdentity {
        engine: scope.target.engine(),
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("cluster"),
        native: NativeIdentity::new(member),
    });
    DiagnosticScope {
        partition: SourcePartition::InstanceLocal { member, epoch: Some(epoch.into()) },
        native_epoch: Some(epoch.into()),
        ..scope
    }
}

/// An incident of the first run that was seen last at this minute.
fn seen_until(signal: Signal, minute: u32) -> HistoryOf<Episode> {
    let scope = run(Some("one"), "first run");
    let first = EpisodeHistory::start(scope, signal, at(0), evidence("first")).unwrap();
    HistoryOf::<Episode> { last_seen_at: at(minute), latest: read("latest", 2), ..first }
}

/// The row of this read, which was the collector's read with this number.
fn read(name: &str, number: u32) -> DiagnosticEvidenceRef {
    let mut row = evidence(name);
    row.capture.revision.as_mut().unwrap().sequence = number.to_string();
    row
}

/// When the incident ended, by a read of this run whose server says that it was started at this minute.
fn ended(open: &HistoryOf<Episode>, scope: &DiagnosticScope<Never>, started: Option<u32>) -> Option<UtcInstant> {
    let proof = open.ended_by_new_process(scope, &read("next", 3).capture_ref(), &at(8), started.map(at).as_ref())?;
    let DiagnosticRecoveryProof::ServerRestarted { at, .. } = proof else { panic!("a restart") };
    Some(at)
}

#[test]
fn a_restart_ends_what_lived_in_the_process_when_the_server_started() {
    let waits = seen_until(Signal::Waits, 5);
    let next = run(Some("one"), "next run");
    assert_eq!(ended(&waits, &next, Some(7)), Some(at(7)));

    let disk = seen_until(Signal::Listed, 5);
    assert_eq!(ended(&disk, &next, Some(7)), None, "it is still there");
    assert!(disk.is_known_in(&next) && !waits.is_known_in(&next), "only this one can be seen again");
    assert!(!disk.is_known_in(&run(Some("two"), "next run")), "another server says nothing about it");
    let seen_by_read = seen_until(Signal::SeenByRead, 5);
    assert_eq!(ended(&seen_by_read, &next, Some(7)), Some(at(7)), "its request lived there, too");
    for moment in [Signal::Moment, Signal::LostMoment] {
        assert_eq!(ended(&seen_until(moment, 5), &next, Some(7)), None, "nothing goes on that could end: {moment:?}");
    }
}

#[test]
fn only_a_new_start_of_the_same_server_proves_a_restart() {
    let waits = seen_until(Signal::Waits, 5);
    let next = run(Some("one"), "next run");
    assert_eq!(ended(&waits, &next, None), None, "another name of the run isn't a start time");
    assert_eq!(ended(&waits, &next, Some(5)), None, "it was seen in the process that runs now");
    assert_eq!(ended(&waits, &next, Some(3)), None);
    assert_eq!(ended(&waits, &waits.scope, Some(7)), None, "it is the same run");
    assert_eq!(ended(&waits, &run(Some("two"), "next run"), Some(7)), None, "another member was started");
    assert_eq!(ended(&waits, &run(None, "next run"), Some(7)), None, "nobody knows which member it was");
    let unnamed = HistoryOf::<Episode> { scope: run(None, "first run"), ..waits.clone() };
    assert_eq!(ended(&unnamed, &run(None, "next run"), Some(7)), None);
}

#[test]
fn a_read_that_saw_the_trouble_cannot_prove_its_end() {
    let waits = seen_until(Signal::Waits, 5);
    let next = run(Some("one"), "next run");
    for seen in [&waits.first, &waits.latest] {
        assert_eq!(waits.ended_by_new_process(&next, &seen.capture_ref(), &at(8), Some(&at(7))), None, "{seen:?}");
    }
}

/// The poll can't show the trouble, but it shows whether its request is still there. A read of the other kind can end it,
/// too.
#[test]
fn what_only_a_later_read_shows_ends_with_a_poll_or_with_a_read_like_the_first() {
    let open = seen_until(Signal::SeenByRead, 5);
    assert_eq!(open.opened_in(), &*REQUEST);
    let polled = |name: &str, number| DiagnosticCaptureRef {
        source_scope_id: REQUEST.source_scope_id.clone(),
        ..read(name, number).capture_ref()
    };
    let is_over = |capture| {
        let mut over = open.clone();
        let proof = DiagnosticRecoveryProof::CompleteScope { capture };
        over.mark_absent(Miss::Over(proof), &at(20), |_, _| false).unwrap();
        over.recovery_is_consistent()
    };
    assert!(is_over(polled("later poll", 3)) && is_over(read("later read", 3).capture_ref()));
    assert!(!is_over(REQUEST.capture_ref()), "that poll shows the request");
    assert!(!is_over(open.first.capture_ref()) && !is_over(open.latest.capture_ref()));
    let of_another = Digest::sha256(b"another server").into_string();
    assert!(!is_over(DiagnosticCaptureRef { source_scope_id: of_another, ..polled("later poll", 3) }));

    let mut seen_again = open.clone();
    seen_again.observe(&at(9), &read("again", 4)).unwrap();
    assert_eq!((seen_again.lifecycle, seen_again.last_seen_at), (DiagnosticLifecycle::Uncertain, at(9)));
    let waits = seen_until(Signal::Waits, 5);
    assert_eq!((waits.opened_in(), waits.lifecycle), (&waits.first, DiagnosticLifecycle::Active));
}

/// One copy of the database, which says whether it's the only one that takes writes.
fn copy(member: Option<&str>, only_writer: bool) -> DiagnosticScope<Never> {
    DiagnosticScope { only_writer, ..run(member, member.unwrap_or("unnamed")) }
}

/// An incident of the first copy, which took the writes when the second read saw it last at 10:05.
fn seen_in_writer(signal: Signal) -> HistoryOf<Episode> {
    HistoryOf::<Episode> { scope: copy(Some("one"), true), ..seen_until(signal, 5) }
}

/// When the first read of the copy that took over was made. This read has a time by the clock of its server and a number.
fn taken_over(
    open: &HistoryOf<Episode>,
    by: &DiagnosticScope<Never>,
    (minute, number): (u32, u32),
) -> Option<UtcInstant> {
    // Its server had been started long before.
    let proof = open.ended_by_new_process(by, &read("next", number).capture_ref(), &at(minute), Some(&at(0)))?;
    let DiagnosticRecoveryProof::AnotherCopyTookOver { observed_at, .. } = proof else { panic!("another copy") };
    Some(observed_at)
}

#[test]
fn the_copy_that_takes_the_writes_now_ends_what_lived_in_the_one_before() {
    let waits = seen_in_writer(Signal::Waits);
    let (next, after) = (copy(Some("two"), true), (8, 3));
    assert_eq!(taken_over(&waits, &next, after), Some(at(8)));
    let unnamed_start = waits.ended_by_new_process(&next, &read("next", 3).capture_ref(), &at(8), None);
    assert!(unnamed_start.is_some(), "when its server started doesn't matter");
    assert_eq!(taken_over(&seen_in_writer(Signal::Listed), &next, after), None, "it is still there");

    // Each of these leaves one thing open.
    assert_eq!(taken_over(&waits, &copy(None, true), after), None, "it could be the same copy");
    assert_eq!(taken_over(&waits, &copy(Some("two"), false), after), None, "a copy that is only read proves nothing");
    let read_only = HistoryOf::<Episode> { scope: copy(Some("one"), false), ..waits.clone() };
    assert_eq!(taken_over(&read_only, &next, after), None, "a copy that is only read can go on beside the other");

    let mut elsewhere = next;
    let CollectionTarget::Database(database) = &mut elsewhere.target else { panic!("a database") };
    (database.database, database.incarnation) = ("another".into(), Some("another".into()));
    assert_eq!(taken_over(&waits, &elsewhere, after), None, "it is another database");
}

/// The two copies run on two machines, and nobody compares their clocks.
#[test]
fn the_order_of_the_reads_decides_who_took_over_and_not_the_clocks() {
    let (waits, next) = (seen_in_writer(Signal::Waits), copy(Some("two"), true));
    assert_eq!(taken_over(&waits, &next, (3, 3)), Some(at(3)), "its clock is behind that of the other copy");
    let proof = waits.ended_by_new_process(&next, &read("next", 3).capture_ref(), &at(3), None).unwrap();
    assert!(waits.is_ended_by(&proof, &at(3)));
    assert_eq!(taken_over(&waits, &next, (8, 1)), None, "it was read before the trouble was seen in the other one");
    assert_eq!(taken_over(&waits, &next, (8, 2)), None);

    let of = |change: &dyn Fn(&mut culprit_model::CaptureIdentity)| {
        let mut input = read("next", 3).capture_ref();
        change(&mut input.capture);
        waits.ended_by_new_process(&next, &input, &at(8), None).is_some()
    };
    assert!(!of(&|capture| capture.revision = None), "nobody numbered this read");
    assert!(
        !of(&|capture| capture.revision.as_mut().unwrap().outbox_id = "other".into()),
        "another queue counts for itself"
    );
    let next_owner = |capture: &mut culprit_model::CaptureIdentity| {
        let revision = capture.revision.as_mut().unwrap();
        (revision.owner_epoch, revision.sequence) = ("2".into(), "1".into());
    };
    assert!(of(&next_owner), "the collector was started again and counts from one");
}

/// Nobody looked while the other copy took the writes, so the same one answers again.
#[test]
fn a_failover_there_and_back_is_no_other_copy() {
    let waits = seen_in_writer(Signal::Waits);
    assert_eq!(taken_over(&waits, &waits.scope, (8, 3)), None, "the same process goes on and can be asked");
    let restarted = DiagnosticScope { only_writer: true, ..run(Some("one"), "next run") };
    let proof = waits.ended_by_new_process(&restarted, &read("next", 3).capture_ref(), &at(8), Some(&at(7)));
    assert!(matches!(proof, Some(DiagnosticRecoveryProof::ServerRestarted { .. })), "{proof:?}");

    // With a look in between, each change ends what lived in the copy before.
    let other = HistoryOf::<Episode> { scope: copy(Some("two"), true), ..waits.clone() };
    assert_eq!(taken_over(&other, &waits.scope, (8, 3)), Some(at(8)));
}

/// It takes the writes for as long as it says so, and it can start to while its process goes on.
#[test]
fn who_takes_the_writes_is_no_part_of_the_scope() {
    let (reads, writes) = (copy(Some("one"), false), copy(Some("one"), true));
    assert!(reads.same_scope(&writes) && reads.key().unwrap() == writes.key().unwrap());
}

#[test]
fn the_next_run_is_asked_only_about_what_outlives_the_one_before() {
    let (next, other) = (run(Some("one"), "next run"), run(Some("two"), "next run"));
    let (waits, disk) = (seen_until(Signal::Waits, 5), seen_until(Signal::Listed, 5));
    assert!(waits.can_ask_about_records(&waits.scope.partition), "its own run");
    assert!(!waits.can_ask_about_records(&next.partition));
    assert!(disk.can_ask_about_records(&next.partition) && !disk.can_ask_about_records(&other.partition));

    let poll = disk.latest.source_scope_id.as_str();
    assert!(waits.can_ask_who_waits(&waits.scope, "another poll") && !waits.can_ask_who_waits(&next, poll));
    assert!(disk.can_ask_who_waits(&next, poll) && !disk.can_ask_who_waits(&other, poll));
    assert!(!disk.can_ask_who_waits(&next, "another poll"), "the new run hasn't shown it yet");
}

/// The question goes to the run that showed the trouble last. Without it, an incident about a full disk asks nothing more
/// after a restart, and its page stays as it was before.
#[test]
fn an_incident_asks_about_a_request_of_its_own_poll_and_of_the_next_run_if_it_goes_on_there() {
    let shown_by = |scope: &DiagnosticScope<Never>, row: &DiagnosticEvidenceRef, minute| ActivityRequestFocus {
        parent: row.clone(),
        target: scope.target.clone(),
        partition: scope.partition.clone(),
        database_writable: Some(true),
        source: scope.source.clone(),
        epoch: scope.native_epoch.clone(),
        original_observed_at: at(minute).as_str().into(),
        original: (),
        statement_identity: None,
    };
    let next = run(Some("one"), "next run");
    for (signal, goes_on) in [(Signal::Waits, false), (Signal::Listed, true)] {
        let open = seen_until(signal, 5);
        assert!(open.matches_request_source(&shown_by(&open.scope, &open.latest, 5)), "{signal:?}: its own poll");
        let mut row = open.latest.clone();
        row.source_scope_id = next.receipt_scope_id().unwrap();
        let after = HistoryOf::<Episode> { latest: row.clone(), ..open.clone() };
        assert_eq!(after.matches_request_source(&shown_by(&next, &row, 5)), goes_on, "{signal:?}: the next run's");
    }
}

/// Until somebody reads the server itself, a database tells about its shortage. Then the server's own incident goes on with it.
#[test]
fn an_incident_goes_on_at_the_server_only_in_the_one_that_the_server_has() {
    let ends = |signal: Signal, known_by: Option<KnownBy>, minute: u32| {
        let other = known_by.map(|known_by| CaseLink { id: "a".repeat(64), first_seen_at: at(1), known_by });
        let open = HistoryOf::<Episode> { goes_on_in: other, ..seen_until(signal, 5) };
        let capture = DiagnosticCaptureRef {
            source_scope_id: open.first.source_scope_id.clone(),
            ..read("next", 3).capture_ref()
        };
        open.accepts_recovery(&DiagnosticRecoveryProof::GoesOnAtTheServer { capture, observed_at: at(minute) })
    };
    assert!(ends(Signal::Behind, Some(KnownBy::Server), 8));
    assert!(!ends(Signal::Behind, Some(KnownBy::Server), 4), "it was seen in the database after that");
    assert!(!ends(Signal::Behind, None, 8), "nobody knows where it goes on");
    assert!(!ends(Signal::Behind, Some(KnownBy::Name), 8), "that one is about a lock");
    assert!(
        !ends(Signal::Waits, Some(KnownBy::Server), 8),
        "the server has no incident about a trouble of this database"
    );
}

#[test]
fn a_replica_has_caught_up_when_a_later_read_of_the_same_run_shows_it_where_it_was() {
    let behind = seen_until(Signal::Behind, 5);
    let ends = |open: &HistoryOf<Episode>, value: u64, minute: u32| {
        let reference = read("next", 3);
        let reference = DiagnosticEvidenceRef { source_scope_id: open.first.source_scope_id.clone(), ..reference };
        open.accepts_recovery(&DiagnosticRecoveryProof::ReplicationGaugeReturned {
            capture: reference.capture_ref(),
            observed_at: at(minute),
            point: Box::new(ReplicationPressurePoint { reference, value: Counter::new(value) }),
        })
    };
    assert!(ends(&behind, 10, 8));
    assert!(!ends(&behind, 11, 8), "it's still behind");
    assert!(!ends(&behind, 10, 4), "it was behind after that");
    let mut unknown = behind;
    unknown.scope.native_epoch = None;
    assert!(!ends(&unknown, 10, 8), "nobody knows which run of the server this is");
}
