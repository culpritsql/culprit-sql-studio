use super::{super::finding::of_finding, MOST_WAITS};
use crate::{
    blocking::{
        SeenAt,
        made_up_engine::{ENGINE, Point, index, receipt, request, session_owner, waits_on},
        taking_part,
    },
    case::{FoundStatement, Role, RowsOfFinding, Status, who, with_later_history},
    work_share::WorkShareDiagnosis,
};
use culprit_check_kit::test_support::{ScanFixture, findings};
use culprit_model::{
    CaptureIdentity, Counter, NativeIdentity, NativeQueryIdentity, UtcInstant, WaitClass,
    finding::Finding,
    plan::{DefinitionPayload, digest},
    workload::{RecordedTotals, RecordedWaits, family::RecordedWork},
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream, batch_id,
    blocking::SeenWait,
    derived_diagnosis::{
        DefinedQuery, DerivedCase, MAX_DERIVED_SQL_BYTES,
        participants::{DerivedHistoryMatch as History, DerivedWhen},
    },
};

mod counted_waits;
mod failed_runs;

const UPDATE: &str = "UPDATE app.day_totals SET state = 1";

fn query(id: &str) -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() }
}

fn exactly(id: &str) -> History {
    History::Exact { query: query(id), plans: vec![], evidence: vec![receipt(&request("60"))] }
}

fn of_the_same_hash(id: &str) -> History {
    History::Family { queries: vec![query(id)], omitted_queries: 0, evidence: vec![receipt(&request("60"))] }
}

fn capture(at: &str) -> DiagnosticCaptureRef {
    DiagnosticCaptureRef {
        capture: CaptureIdentity { observation_id: at.into(), revision: None },
        manifest_sha256: digest(at.as_bytes()).into(),
        source_scope_id: digest(b"source"),
    }
}

fn matched(history: History) -> FoundStatement {
    FoundStatement { history, text: None }
}

/// A poll in this minute saw session 60 wait for `blocker`. `ran` is what the history says about the statement of 60.
fn seen(minute: u32, blocker: &str, waited_ms: Option<u64>, ran: Option<History>) -> SeenWait {
    seen_running(request("60"), minute, blocker, waited_ms, ran)
}

fn seen_running(
    mut waiter: Point,
    minute: u32,
    blocker: &str,
    waited_ms: Option<u64>,
    ran: Option<History>,
) -> SeenWait {
    let at = format!("2026-11-13T10:{minute:02}:00Z");
    waits_on(&mut waiter, vec![session_owner(&request::<std::convert::Infallible>(blocker))]);
    waiter.wait.as_mut().unwrap().elapsed_ms = waited_ms.map(Counter::new);
    let rows = [request(blocker), waiter];
    let index = index(&rows);
    let receipts: Vec<_> = rows.iter().map(receipt).collect();
    let receipts = rows.iter().zip(&receipts).map(|(row, receipt)| (row.key.clone(), receipt)).collect();
    let taken = taking_part(&SeenAt::new(&index, &receipts, &at, true), &rows[1].key, None, &ENGINE).unwrap();
    let known = with_later_history(&taken, |entry, _| ran.clone().filter(|_| entry.is(Role::Affected)).map(matched));
    SeenWait {
        at: UtcInstant::parse(&at).unwrap(),
        capture: capture(&at),
        waiting: 1,
        longest: waited_ms.map(Counter::new),
        taken: known.unwrap_or(taken),
    }
}

/// Query 51 ran for a minute in this hour and waited so long.
fn waited(class: WaitClass, waited_ms: f64) -> Finding {
    let work = |elapsed_ms: f64, waited_ms: f64| {
        let waits = RecordedWaits { known_ms: [(class, waited_ms)].into(), unassigned_ms: 0.0 };
        let totals = RecordedTotals { waits: Some(waits), ..RecordedTotals::nothing() };
        RecordedWork { calls: 9.0, elapsed_ms: Some(elapsed_ms), totals, ..RecordedWork::nothing() }
    };
    let scan = ScanFixture::healthy()
        .query("51", UPDATE, |_| {})
        .recorded_statement("0B", &[("51", work(60_000.0, waited_ms))])
        // Others waited longer, so only its run time is a large part of the hour.
        .recorded_elsewhere(&work(40_000.0, 90_000.0));
    let mut found = findings(&scan.admit(), &WorkShareDiagnosis);
    assert_eq!(found.len(), 1);
    found.remove(0)
}

fn row(stream: TelemetryStream, native_key: NativeRecordIdentity) -> DiagnosticEvidenceRef {
    let batch_id = batch_id("made-up", stream).unwrap();
    DiagnosticEvidenceRef { stream, native_key, record_id: digest(b"51").into(), batch_id, ..receipt(&request("51")) }
}

fn text(sql: &str) -> DefinedQuery {
    DefinedQuery {
        identity: query("51"),
        reference: row(TelemetryStream::QueryDefinitions, NativeRecordIdentity::QueryDefinition(digest(b"51"))),
        sql: DefinitionPayload::from_redacted_text(sql.into()),
    }
}

fn case_of(finding: &Finding, sql: &str, seen: &[SeenWait]) -> DerivedCase {
    let measured = row(TelemetryStream::QueryRuntime, NativeRecordIdentity::Runtime(NativeIdentity::new("51-7")));
    let hour = DerivedWhen::measured("2026-11-13T10:00:00Z", "2026-11-13T11:00:00Z").unwrap();
    let case = of_finding(
        finding,
        &finding.facts,
        RowsOfFinding::of_one(Some(text(sql)), Some(measured)),
        &hour,
        who::HEAVY_STATEMENT,
        seen,
    )
    .unwrap();
    assert!(case.is_valid(), "{case:#?}");
    case
}

fn who_held_it_up(case: &DerivedCase) -> Vec<&str> {
    let mut blockers: Vec<_> = case.participants.edges.iter().filter_map(|edge| edge.blocker_id()).collect();
    blockers.sort_unstable();
    blockers
}

fn held_up() -> Finding {
    waited(WaitClass::Lock, 59_000.0)
}

#[test]
fn a_finding_about_a_statement_that_waited_for_locks_names_who_held_it_up() {
    let ran = Some(exactly("51"));
    let polls = [seen(5, "71", Some(40), ran.clone()), seen(6, "72", Some(1_900), ran)];
    let case = case_of(&held_up(), UPDATE, &polls);
    assert_eq!(who_held_it_up(&case), ["71", "72"]);
    assert_ne!(case.status, Status::Unestablished);
    let [claim] = case.claims.as_slice() else { panic!("{:?}", case.claims) };
    let shown = "In this time, at least 2 looks at the running requests found this statement waiting for a lock, for up to \
                 1.9 s. Who held it up then is shown here. Its other waits can have had other causes.";
    assert_eq!(&*claim.text, shown);

    let nobody_looked = case_of(&held_up(), UPDATE, &[]);
    assert_eq!((nobody_looked.status, nobody_looked.claims.len()), (Status::Unestablished, 0));
    assert_eq!(nobody_looked.participants.entries.len(), 1);
}

#[test]
fn a_wait_that_nobody_measured_is_told_without_a_time() {
    let case = case_of(&held_up(), UPDATE, &[seen(5, "71", None, Some(exactly("51")))]);
    let shown =
        "In this time, at least 1 look at the running requests found this statement waiting for a lock. Who held";
    assert!(case.claims[0].text.starts_with(shown), "{}", &*case.claims[0].text);
}

#[test]
fn a_wait_of_another_statement_says_nothing_about_this_one() {
    for ran in [Some(exactly("52")), Some(of_the_same_hash("51")), None] {
        let case = case_of(&held_up(), UPDATE, &[seen(5, "71", Some(40), ran.clone())]);
        assert_eq!((who_held_it_up(&case).len(), case.claims.len()), (0, 0), "{ran:?}");
    }
    // Session 71 ran query 51 while the other one waited for it.
    let mut other_side = seen(5, "71", Some(40), None);
    other_side.taken =
        with_later_history(&other_side.taken, |entry, _| (!entry.is(Role::Affected)).then(|| matched(exactly("51"))))
            .unwrap();
    assert!(who_held_it_up(&case_of(&held_up(), UPDATE, &[other_side])).is_empty());
}

/// Half of its time is the limit, and only for locks.
#[test]
fn who_held_a_lock_matters_only_if_locks_made_the_statement_slow() {
    let named = |finding: &Finding| {
        let case = case_of(finding, UPDATE, &[seen(5, "71", Some(40), Some(exactly("51")))]);
        !who_held_it_up(&case).is_empty()
    };
    assert!(named(&waited(WaitClass::Lock, 30_001.0)));
    assert!(!named(&waited(WaitClass::Lock, 30_000.0)));
    assert!(!named(&waited(WaitClass::Network, 59_000.0)));
    let mut asked = waited(WaitClass::Lock, 30_000.0);
    asked.facts.lock_wait = Some(culprit_model::finding::FindingLockWait { ms: 5.0, versioning_candidate: false });
    assert!(named(&asked), "the finding is about its lock waits");
}

#[test]
fn the_longest_waits_go_into_the_finding_and_all_of_them_count() {
    let ran = || Some(exactly("51"));
    let polls = [
        seen(5, "71", Some(40), ran()),
        seen(6, "72", None, ran()),
        seen(7, "73", Some(700), ran()),
        seen(8, "74", Some(90), ran()),
    ];
    let case = case_of(&held_up(), UPDATE, &polls);
    assert_eq!(who_held_it_up(&case), ["71", "73", "74"]);
    assert_eq!(who_held_it_up(&case).len(), MOST_WAITS);
    assert!(case.claims[0].text.contains("at least 4 looks"), "{}", &*case.claims[0].text);
}

/// A case has room for one text of the greatest length and half of another.
#[test]
fn the_statement_itself_stays_whole_if_there_is_no_room_for_everybody() {
    let longest = "x".repeat(MAX_DERIVED_SQL_BYTES);
    let of_length = |bytes: usize| {
        let mut wait = seen(5, "71", Some(40), Some(exactly("51")));
        let entries = wait.taken.entries.iter_mut();
        for text in entries.flat_map(|entry| &mut entry.statements).flat_map(|known| known.texts_mut()) {
            *text = DefinitionPayload::from_redacted_text("y".repeat(bytes));
        }
        case_of(&held_up(), &longest, &[wait])
    };
    let alone = case_of(&held_up(), &longest, &[]);
    for bytes in [10, MAX_DERIVED_SQL_BYTES] {
        let case = of_length(bytes);
        let own = &alone.participants.entries[0].statements;
        assert!(case.participants.entries.iter().any(|entry| entry.statements == *own), "{bytes}");
    }
    assert_eq!(who_held_it_up(&of_length(10)), ["71"]);
}
