use super::*;
use crate::outbox::{
    fixture::{FixtureCaptures, journal},
    repository::CaptureJournal,
};
use culprit_model::{NativeIdentity, UtcInstant, derived_diagnosis::CollectedQueryPopulation, ledger::UtcHour};

const VERSION: u32 = 7;

struct Input<'a> {
    id: &'a str,
    evidence_only: bool,
    acknowledged: bool,
}

const DIAGNOSED: Input<'_> = Input { id: "first", evidence_only: false, acknowledged: true };

fn enrolled(root: &std::path::Path, inputs: &[Input<'_>]) -> CaptureJournal<FixtureCaptures> {
    let mut journal = journal(root, 1 << 30);
    let enroll = |tx: &CaptureTx<'_>| {
        for input in inputs {
            tx.db()
                .execute(
                    "INSERT INTO diagnostic_inputs(observation_id,controller_version,parent_json,source_json,connection,
                      acknowledged,charged_bytes,evidence_only) VALUES(?1,?2,'{}','{}','fixture',?3,0,?4)",
                    params![input.id, VERSION, input.acknowledged, input.evidence_only],
                )
                .map_err(failed_here!())?;
        }
        Ok(())
    };
    journal.with_tx(enroll).unwrap();
    journal
}

fn hour(at: &str) -> RecordedHour {
    let hour = UtcInstant::parse(at).unwrap();
    let until = UtcHour::containing(&hour).end().unwrap();
    RecordedHour { history: CollectedQueryPopulation::Unpartitioned, hour, until, heavy: vec![], finished: vec![] }
}

fn on_replica(of: RecordedHour) -> RecordedHour {
    let history = CollectedQueryPopulation::Population { identity: NativeIdentity::new("2") };
    RecordedHour { history, ..of }
}

fn save(journal: &mut CaptureJournal<FixtureCaptures>, id: &str, recorded: &RecordedHour) {
    journal.with_tx(|tx| save_hour(tx, id, recorded)).unwrap();
}

fn next(journal: &CaptureJournal<FixtureCaptures>) -> Option<WaitingHour> {
    journal.with_conn(|conn| next_hour(conn, VERSION, &[])).unwrap()
}

fn pins(journal: &CaptureJournal<FixtureCaptures>) -> i64 {
    let count = |conn: &JournalRead<'_>| {
        let count = "SELECT count(*) FROM diagnostic_pins WHERE substr(owner,1,14)='analyzed-hour:'";
        conn.db().query_row(count, [], |row| row.get(0)).map_err(failed_here!())
    };
    journal.with_conn(count).unwrap()
}

#[test]
fn an_hour_waits_with_its_capture_until_it_is_removed() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = enrolled(root.path(), &[DIAGNOSED, Input { id: "second", ..DIAGNOSED }]);
    save(&mut journal, "first", &hour("2030-05-06T04:00:00Z"));
    save(&mut journal, "second", &hour("2030-05-06T05:00:00Z"));
    let waiting = next(&journal).unwrap();
    assert_eq!((waiting.observation_id.as_str(), waiting.recorded().unwrap()), ("first", hour("2030-05-06T04:00:00Z")));
    assert_eq!(pins(&journal), 2);
    journal.with_tx(|tx| remove_hour(tx, &waiting)).unwrap();
    assert_eq!((next(&journal).unwrap().observation_id.as_str(), pins(&journal)), ("second", 1));
}

#[test]
fn a_later_analysis_of_the_same_capture_replaces_the_earlier_one() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = enrolled(root.path(), &[DIAGNOSED]);
    let (first, second) = (hour("2030-05-06T04:00:00Z"), hour("2030-05-06T05:00:00Z"));
    save(&mut journal, "first", &first);
    save(&mut journal, "first", &second);
    let of_first = |journal: &CaptureJournal<_>| journal.with_conn(|conn| hours_of(conn, "first")).unwrap();
    assert_eq!((of_first(&journal), pins(&journal)), (vec![second.clone()], 1));
    // Each history of the capture has its own.
    save(&mut journal, "first", &on_replica(first.clone()));
    assert_eq!((of_first(&journal), pins(&journal)), (vec![second, on_replica(first)], 2));
    assert!(journal.with_conn(|conn| hours_of(conn, "second")).unwrap().is_empty());
}

#[test]
fn only_a_capture_with_an_own_diagnosis_that_is_done_opens_incidents() {
    let root = tempfile::tempdir().unwrap();
    let evidence = Input { id: "evidence", evidence_only: true, ..DIAGNOSED };
    let mut journal = enrolled(root.path(), &[evidence, Input { acknowledged: false, ..DIAGNOSED }]);
    for id in ["evidence", "unknown", "first"] {
        save(&mut journal, id, &hour("2030-05-06T04:00:00Z"));
    }
    assert!(next(&journal).is_none());
    assert_eq!(pins(&journal), 1, "it waits for the diagnosis");
    let done = "UPDATE diagnostic_inputs SET acknowledged=1";
    journal.with_tx(|tx| tx.db().execute(done, []).map(drop).map_err(failed_here!())).unwrap();
    assert_eq!(next(&journal).unwrap().observation_id, "first");
    assert!(journal.with_conn(|conn| next_hour(conn, VERSION + 1, &[])).unwrap().is_none());
}

#[test]
fn a_damaged_capture_takes_its_hours_along() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = enrolled(root.path(), &[DIAGNOSED, Input { id: "second", ..DIAGNOSED }]);
    for id in ["first", "second"] {
        save(&mut journal, id, &hour("2030-05-06T04:00:00Z"));
    }
    journal.with_tx(|tx| discard(tx, "first")).unwrap();
    assert_eq!((next(&journal).unwrap().observation_id.as_str(), pins(&journal)), ("second", 1));
}

#[test]
fn what_waits_counts_as_used_room() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = enrolled(root.path(), &[DIAGNOSED]);
    let used = |journal: &CaptureJournal<_>| journal.with_conn(charged_bytes).unwrap();
    let before = used(&journal);
    let recorded = hour("2030-05-06T04:00:00Z");
    save(&mut journal, "first", &recorded);
    let bytes = serde_json::to_vec(&recorded).unwrap().len() as u64;
    assert!(used(&journal) >= before + bytes);
    let waiting = next(&journal).unwrap();
    journal.with_tx(|tx| remove_hour(tx, &waiting)).unwrap();
    assert_eq!(used(&journal), before);
}
