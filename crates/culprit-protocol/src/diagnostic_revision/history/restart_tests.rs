//! What a restart of the server says about an incident: what lived in its process is over, what is on its disks goes on.
use super::*;
use crate::{
    SourcePartition,
    diagnostic_revision::HistoryOf,
    source_read::tests::{
        at,
        episode::{Episode, Never, Signal, evidence},
        incident,
    },
};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};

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
    HistoryOf::<Episode> { last_seen_at: at(minute), latest: evidence("latest"), ..first }
}

/// When the incident ended, by a read of this run whose server says that it was started at this minute.
fn ended(open: &HistoryOf<Episode>, scope: &DiagnosticScope<Never>, started: Option<u32>) -> Option<UtcInstant> {
    let proof = open.ended_by_restart(scope, &evidence("next").capture_ref(), started.map(at).as_ref())?;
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
    for moment in [Signal::OneCapture, Signal::Moment] {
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
    for seen in ["first", "latest"] {
        let proof = waits.ended_by_restart(&next, &evidence(seen).capture_ref(), Some(&at(7)));
        assert_eq!(proof, None, "{seen}");
    }
}
