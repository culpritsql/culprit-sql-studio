use super::*;
use crate::collector::outbox::{repository::Journal, tests};
use culprit_model::{
    ActivityKey, CaptureIdentity, CaptureRevision, Counter, Digest, NativeActivityIdentity, NativeIdentity, UtcInstant,
    derived_diagnosis::DerivedParticipantRole,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, EvidenceOrigin, NativeRecordIdentity, OutboxLimits,
    REPRESENTATION_VERSION, TelemetryStream, batch_id,
    blocking::SeenWait,
    derived_diagnosis::participants::{DerivedParticipant, DerivedParticipants, DerivedWhen},
};

const VERSION: u32 = DIAGNOSTIC_CONTROLLER_VERSION;

/// The row of the poll that shows who waited.
fn seen_in(poll: &DiagnosticCaptureRef) -> DiagnosticEvidenceRef {
    let stream = TelemetryStream::ActivityObservations;
    let session = NativeActivityIdentity { id: "61".into(), generation: "login".into() };
    DiagnosticEvidenceRef {
        origin: EvidenceOrigin::Capture,
        manifest_sha256: poll.manifest_sha256.clone(),
        source_scope_id: poll.source_scope_id.clone(),
        stream,
        native_key: NativeRecordIdentity::Activity(ActivityKey { session, request: None, transaction: None }),
        batch_id: batch_id(&poll.capture.observation_id, stream).unwrap(),
        record_id: Digest::sha256(b"row").as_str().into(),
        payload_sha256: Digest::sha256(b"payload").as_str().into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
        capture: poll.capture.clone(),
    }
}

/// A wait that a poll saw so many minutes after the hour of the fixture began.
fn short(source: &CollectionDescription, minutes: i64, row: &str, waited_ms: u64) -> ShortWait {
    let from = UtcInstant::parse(&source.query_history().unwrap().interval.from).unwrap();
    let at = UtcInstant::from_datetime(from.datetime() + chrono::TimeDelta::minutes(minutes)).unwrap();
    let digest = Digest::sha256(b"poll").as_str().to_owned();
    let number = (minutes + 2).to_string();
    let revision = CaptureRevision { outbox_id: digest.clone(), owner_epoch: "1".into(), sequence: number };
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity { observation_id: format!("poll {minutes}"), revision: Some(revision) },
        manifest_sha256: digest.as_str().into(),
        source_scope_id: digest,
    };
    let mut session =
        DerivedParticipant::new(None, DerivedWhen::look(at.canonical()), [DerivedParticipantRole::Affected]);
    session.evidence.push(seen_in(&capture));
    let mut taken = DerivedParticipants::default();
    taken.add(session).unwrap();
    ShortWait {
        waited_for: Some(ObservedWaitResource { kind: WaitResourceKind::DataLock, native: NativeIdentity::new(row) }),
        wait: SeenWait { at, capture, waiting: 1, longest: Some(Counter::new(waited_ms)), taken },
    }
}

/// How long the kept waits of each thing lasted.
fn found(journal: &Journal, source: &CollectionDescription) -> Vec<Vec<u64>> {
    let pages = journal.with_conn(|conn| during(conn, source, &[])).unwrap();
    let longest = |wait: &SeenWait| wait.longest.unwrap().get();
    pages.iter().map(|page| page.kept.iter().map(longest).collect()).collect()
}

#[test]
fn an_hour_is_explained_with_the_waits_that_its_own_polls_saw() {
    let root = tempfile::tempdir().unwrap();
    let limits = OutboxLimits { max_bytes: 1 << 30, max_captures: 2 };
    let mut journal = Journal::create(&root.path().join("journal.sqlite3"), &"a".repeat(32), limits).unwrap();
    let source = tests::source();
    let target = source.target.clone();
    let mut poll = |version, seen: &[ShortWait]| journal.with_tx(|tx| keep(tx, &target, version, seen)).unwrap();
    poll(VERSION, &[short(&source, 5, "1", 40), short(&source, 5, "2", 900)]);
    let second = [short(&source, 6, "1", 300)];
    poll(VERSION, &second);
    poll(VERSION, &second);
    poll(VERSION, &[short(&source, -1, "1", 5_000), short(&source, 60, "1", 6_000)]);
    poll(VERSION + 1, &[short(&source, 7, "1", 7_000)]);
    assert_eq!(found(&journal, &source), [vec![900], vec![300, 40]]);
    let mut before = source.clone();
    let culprit_core::telemetry::SourceObservation::QueryHistory(history) = &mut before.observation else {
        panic!("a query history")
    };
    let [from, until] = [&history.interval.from, &history.interval.until].map(|at| {
        let at = UtcInstant::parse(at).unwrap();
        (at.datetime() - chrono::TimeDelta::hours(1)).to_rfc3339()
    });
    (history.interval.from, history.interval.until) = (from, until);
    assert_eq!(found(&journal, &before), [vec![5_000]]);
}
