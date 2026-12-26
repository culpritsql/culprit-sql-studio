use super::*;
use crate::outbox::{
    fixture::{FixtureCaptures, journal},
    repository::CaptureJournal,
};
use culprit_model::{
    CaptureRevision, Counter, Digest, NativeIdentity, derived_diagnosis::DerivedParticipantRole,
    plan::DefinitionPayload, wait_resources::WaitResourceKind,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, EvidenceOrigin, NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream, batch_id,
    blocking::SeenWait,
    derived_diagnosis::{
        MAX_DERIVED_SQL_BYTES,
        participants::{
            DerivedParticipant, DerivedParticipantStatement, DerivedParticipants, DerivedStatement, DerivedWhen,
        },
    },
};

type Journal = CaptureJournal<FixtureCaptures>;

fn at(hour: u32) -> UtcInstant {
    UtcInstant::parse(&format!("2030-05-{:02}T{:02}:00:00Z", 6 + hour / 24, hour % 24)).unwrap()
}

fn row(id: &str) -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::DataLock, native: NativeIdentity::new(id) }
}

/// The row of the capture that shows what waited.
fn seen_in(capture: &DiagnosticCaptureRef) -> DiagnosticEvidenceRef {
    let stream = TelemetryStream::QueryRuntime;
    DiagnosticEvidenceRef {
        origin: EvidenceOrigin::Capture,
        manifest_sha256: capture.manifest_sha256.clone(),
        source_scope_id: capture.source_scope_id.clone(),
        stream,
        native_key: NativeRecordIdentity::Runtime(NativeIdentity::new("1")),
        batch_id: batch_id(&capture.capture.observation_id, stream).unwrap(),
        record_id: Digest::sha256(b"row").into_string(),
        payload_sha256: Digest::sha256(b"payload").into_string().into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
        capture: capture.capture.clone(),
    }
}

/// A wait for this row, and statements with so many characters together that took part in it.
fn page(hour: u32, waited_for: Option<ObservedWaitResource>, longest: Option<u64>, text: usize) -> SeenWaits {
    let mut session = DerivedParticipant::new(None, DerivedWhen::Unknown, [DerivedParticipantRole::Affected]);
    session.statements.extend((0..text).step_by(MAX_DERIVED_SQL_BYTES).map(|from| {
        let sql = DefinitionPayload::from_redacted_text("x".repeat(MAX_DERIVED_SQL_BYTES.min(text - from)));
        DerivedParticipantStatement::Suffered { statement: DerivedStatement::new(sql) }
    }));
    let digest = Digest::json(&hour).unwrap().as_str().to_owned();
    let number = (hour + 1).to_string();
    let revision = CaptureRevision { outbox_id: digest.clone(), owner_epoch: "1".into(), sequence: number };
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity { observation_id: format!("poll {hour}"), revision: Some(revision) },
        manifest_sha256: digest.as_str().into(),
        source_scope_id: digest,
    };
    session.evidence.push(seen_in(&capture));
    let mut taken = DerivedParticipants::default();
    taken.add(session).unwrap();
    let wait = SeenWait { at: at(hour), capture, waiting: 1, longest: longest.map(Counter::new), taken };
    SeenWaits { waited_for, hour: at(hour), kept: vec![wait], others: 0, longest_other: None }
}

fn save(journal: &mut Journal, database: &str, page: &SeenWaits) {
    journal.with_tx(|tx| save_seen_waits(tx, database, page)).unwrap();
}

fn kept(journal: &Journal, database: &str, hour: u32) -> Vec<SeenWaits> {
    journal.with_conn(|conn| seen_waits_in(conn, database, &at(hour), 1_000)).unwrap()
}

#[test]
fn an_hour_has_one_page_for_each_thing_and_the_longest_wait_comes_first() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let (short, long, unknown) =
        (page(1, Some(row("1")), Some(40), 10), page(1, Some(row("2")), Some(700), 10), page(1, None, None, 10));
    for page in [&short, &long, &unknown] {
        save(&mut journal, "orders", page);
    }
    save(&mut journal, "orders", &page(2, Some(row("1")), Some(9_000), 10));
    save(&mut journal, "archive", &page(1, Some(row("1")), Some(9_000), 10));
    assert_eq!(kept(&journal, "orders", 1), [long.clone(), short.clone(), unknown.clone()]);
    let first = journal.with_conn(|conn| seen_waits_in(conn, "orders", &at(1), 1)).unwrap();
    assert_eq!(first, std::slice::from_ref(&long));

    let find = |waited_for: Option<ObservedWaitResource>| {
        journal.with_conn(|conn| seen_waits_for(conn, "orders", &at(1), waited_for.as_ref())).unwrap()
    };
    assert_eq!((find(Some(row("1"))), find(None), find(Some(row("3")))), (Some(short), Some(unknown), None));

    let longer = page(1, Some(row("1")), Some(800), 10);
    save(&mut journal, "orders", &longer);
    assert_eq!(kept(&journal, "orders", 1)[..2], [longer, long], "it takes the place of the page before");
}

#[test]
fn an_hour_stays_for_a_day() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    save(&mut journal, "orders", &page(0, None, Some(40), 10));
    save(&mut journal, "orders", &page(25, None, Some(40), 10));
    assert_eq!(kept(&journal, "orders", 0).len(), 1);
    save(&mut journal, "orders", &page(26, None, Some(40), 10));
    assert_eq!((kept(&journal, "orders", 0).len(), kept(&journal, "orders", 25).len()), (0, 1));
}

#[test]
fn a_page_that_breaks_a_rule_is_not_kept() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    save(&mut journal, "orders", &SeenWaits { kept: vec![], ..page(1, None, Some(40), 10) });
    assert_eq!(kept(&journal, "orders", 1), []);
}

#[test]
fn the_shortest_waits_of_the_oldest_hour_make_room() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let text = 100 * 1024;
    let fits = usize::try_from(MAX_BYTES).unwrap() / text;
    for number in 0..fits as u64 {
        save(&mut journal, "orders", &page(1, Some(row(&number.to_string())), Some(number), text));
    }
    save(&mut journal, "orders", &page(2, None, None, text));
    let hour = kept(&journal, "orders", 1);
    assert!((1..fits).contains(&hour.len()));
    assert_eq!(hour[0].waited_for, Some(row(&(fits - 1).to_string())), "the longest one stays");
    assert!(hour.iter().all(|page| page.waited_for != Some(row("0"))));
    assert_eq!(kept(&journal, "orders", 2).len(), 1, "the newest hour stays, although nobody measured its wait");
    let used = journal.with_conn(charged_bytes).unwrap();
    assert!(used <= MAX_BYTES as u64 + fits as u64 * 1024);
}
