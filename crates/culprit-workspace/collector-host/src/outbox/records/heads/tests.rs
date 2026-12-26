use super::*;
use crate::outbox::{
    fixture::FixtureCaptures,
    records::registration::MAX_SYNTHESIS_RETAINED_VERSIONS,
    repository::{CaptureJournal, encode},
    room::Kept,
};
use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
use culprit_protocol::{OutboxCaptureState, SourceWorkState};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const HOUR_MS: i64 = 60 * 60 * 1000;
const DAY_MS: i64 = 24 * HOUR_MS;

/// The usual size of what a schedule reads once a day.
const DAILY: [(&str, u64); 9] = [
    ("columns", 353 * KIB),
    ("indexes", 284 * KIB),
    ("tables", 48 * KIB),
    ("objects", 26 * KIB),
    ("foreign-keys", 14 * KIB),
    ("check-constraints", 8 * KIB),
    ("triggers", 8 * KIB),
    ("partitions", 8 * KIB),
    ("statistics", 214 * KIB),
];
/// The query history that an analysis takes statement texts from.
const TEXTS: &str = "statement-texts";
const HOURLY: [(&str, u64); 9] = [
    (TEXTS, 7_500 * KIB),
    ("operational", 23 * KIB),
    ("wait-counters", 20 * KIB),
    ("plan-cache", 60 * KIB),
    ("missing-indexes", 20 * KIB),
    ("index-operations", 80 * KIB),
    ("cleanup", 3 * KIB),
    ("replication", 2 * KIB),
    ("log", KIB),
];

struct Queue {
    journal: CaptureJournal<FixtureCaptures>,
    sequence: i64,
    _root: tempfile::TempDir,
}
impl Queue {
    fn new(limits: OutboxLimits) -> Self {
        let root = tempfile::tempdir().unwrap();
        let journal = CaptureJournal::create(&root.path().join("journal.sqlite3"), &"a".repeat(32), limits).unwrap();
        Self { journal, sequence: 0, _root: root }
    }

    fn write(&mut self, work: impl FnOnce(&CaptureTx<'_>, &mut i64)) {
        let sequence = &mut self.sequence;
        self.journal
            .with_tx(|tx| {
                work(tx, sequence);
                Ok(())
            })
            .unwrap();
    }

    /// One more capture of this kind that analyses of this database read.
    fn retain(&mut self, database: &str, kind: &str, bytes: u64, at: i64) -> String {
        let mut id = String::new();
        self.write(|tx, sequence| id = retain_one(tx, sequence, database, kind, bytes, at));
        id
    }

    fn kinds(&self, database: &str) -> BTreeMap<String, Vec<String>> {
        let mut kinds = BTreeMap::<_, Vec<_>>::new();
        for head in self.journal.with_conn(|conn| select(conn, database)).unwrap() {
            kinds.entry(head.family).or_default().push(head.capture.capture.observation_id);
        }
        kinds
    }

    fn dropped(&self, database: &str) -> Vec<String> {
        self.journal.with_conn(|conn| dropped(conn, database)).unwrap()
    }

    fn room(&self) -> QueueRoom {
        self.journal.with_conn(|conn| QueueRoom::read(conn, self.journal.limits(), 1, Kept::default())).unwrap()
    }

    /// One turn of the worker that empties the queue, up to the point where the archive has to answer.
    fn turn(&mut self) -> Vec<String> {
        let room = self.room();
        if !room.is_ample() {
            self.write(|tx, _| make_room(tx, &room, TURN).unwrap());
        }
        self.journal.next_eviction(TURN).unwrap().into_iter().map(|capture| capture.observation_id).collect()
    }

    fn evict(&mut self, ids: &[String]) {
        self.write(|tx, _| {
            for id in ids {
                tx.db().execute("DELETE FROM captures WHERE observation_id=?1", [id]).unwrap();
            }
        });
    }
}
const TURN: u32 = 8;

fn save(tx: &CaptureTx<'_>, sequence: &mut i64, database: &str, bytes: u64, at: i64, archived: bool) -> String {
    *sequence += 1;
    let id = format!("{sequence:032x}");
    let range = archived.then_some("range");
    tx.db()
        .prepare_cached(
            "INSERT INTO captures(observation_id,epoch,sequence,connection,collection,request_json,state,source_work,
             charged_bytes,archive_range,archive_digest,collected_until_ms)
             VALUES(?1,1,?2,?3,'snapshot','1',?4,?5,?6,?7,?7,?8)",
        )
        .unwrap()
        .execute(params![
            id,
            *sequence,
            database,
            encode(&OutboxCaptureState::Ready).unwrap(),
            encode(&SourceWorkState::Quiescent).unwrap(),
            i64::try_from(bytes).unwrap(),
            range,
            at
        ])
        .unwrap();
    id
}

fn retain_one(tx: &CaptureTx<'_>, sequence: &mut i64, database: &str, kind: &str, bytes: u64, at: i64) -> String {
    let id = save(tx, sequence, database, bytes, at, true);
    let revision =
        CaptureRevision { outbox_id: "a".repeat(32), owner_epoch: "1".into(), sequence: sequence.to_string() };
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity { observation_id: id.clone(), revision: Some(revision) },
        manifest_sha256: digest(id.as_bytes()).into(),
        source_scope_id: digest(database.as_bytes()),
    };
    let (from, until) = (at.to_string(), at.to_string());
    let goes_first = kind == TEXTS;
    let head = ContextHead { capture, source: "{}".into(), from, until, family: kind.into(), goes_first };
    retain(tx, head, database, if goes_first { 1 } else { MAX_SYNTHESIS_RETAINED_VERSIONS }).unwrap();
    id
}

/// Two days of a collector: a poll a minute, which nobody reads later, hourly counters and settings, and the daily
/// catalogs, each database at an hour of its own. How many of them have lost their statement texts at the end.
fn two_days(databases: usize) -> usize {
    let mut queue = Queue::new(OutboxLimits::default());
    let names = (0..databases).map(|index| format!("database-{index}")).collect::<Vec<_>>();
    let mut newest = BTreeMap::<(&str, &str), String>::new();
    for hour in 0..48_usize {
        let at = i64::try_from(hour).unwrap() * HOUR_MS;
        queue.write(|tx, sequence| {
            for (index, name) in names.iter().enumerate() {
                let daily = DAILY.iter().filter(|_| hour % 24 == index % 24);
                for (kind, bytes) in daily.chain(&HOURLY).chain([&("settings", 70 * KIB)]) {
                    newest.insert((name.as_str(), *kind), retain_one(tx, sequence, name, kind, *bytes, at));
                }
                for minute in 0..60 {
                    save(tx, sequence, name, 4 * KIB, at + minute * 60_000, true);
                }
            }
            // The archive has everything, so whatever nobody holds leaves.
            let gone = "DELETE FROM captures WHERE observation_id NOT IN (SELECT observation_id FROM diagnostic_pins)";
            assert!(tx.db().execute(gone, []).unwrap() >= databases * 60);
        });
    }
    let without_texts = names.iter().filter(|name| queue.dropped(name) == [TEXTS]).count();
    for ((name, kind), id) in &newest {
        if *kind == TEXTS && queue.dropped(name) == [TEXTS] {
            continue;
        }
        let kinds = queue.kinds(name);
        assert_eq!(kinds.get(*kind).and_then(|versions| versions.first()), Some(id), "{name} lost its newest {kind}");
    }
    for kind in ["tables", "indexes", "columns", "settings"] {
        assert!(names.iter().all(|name| queue.kinds(name)[kind].len() == 2), "{kind}");
    }
    let dropped = queue.journal.status(1, None).unwrap().dropped_context;
    assert_eq!(dropped.values().sum::<u32>() as usize, without_texts, "nothing else is missing");
    without_texts
}

#[test]
fn five_databases_keep_their_newest_catalogs_through_two_days() {
    assert_eq!(two_days(5), 0);
}

#[test]
fn fifty_databases_keep_their_newest_catalogs_through_two_days() {
    let without_texts = two_days(50);
    assert!((1..50).contains(&without_texts), "only the large query histories don't all fit: {without_texts}");
}

#[test]
fn the_query_history_makes_room_for_every_other_kind_and_the_oldest_one_goes_first() {
    let mut queue = Queue::new(OutboxLimits { max_bytes: 40 * MIB, max_captures: 8192 });
    for database in ["shop", "orders"] {
        queue.retain(database, TEXTS, 3 * MIB, 0);
        queue.retain(database, "tables", MIB, 0);
        queue.retain(database, "tables", MIB, DAY_MS);
    }
    assert!(queue.dropped("shop").is_empty(), "ten megabytes fit");
    queue.retain("shop", "indexes", MIB, DAY_MS);
    assert_eq!((queue.dropped("shop"), queue.dropped("orders")), (vec![TEXTS.to_owned()], vec![]));
    assert_eq!(queue.kinds("shop")["tables"].len(), 2, "not even an old version goes for it");
    queue.retain("shop", TEXTS, 3 * MIB, DAY_MS);
    assert_eq!((queue.dropped("shop"), queue.dropped("orders")), (vec![], vec![TEXTS.to_owned()]));
}

#[test]
fn a_frequent_kind_never_pushes_out_a_rare_one_and_the_oldest_kind_goes_when_there_are_too_many() {
    let mut queue = Queue::new(OutboxLimits::default());
    let rare = queue.retain("shop", "tables", KIB, 0);
    let other = queue.retain("orders", "tables", KIB, 0);
    for minute in 1..200 {
        queue.retain("shop", "counters", KIB, minute);
    }
    assert_eq!(queue.kinds("shop")["tables"], [rare]);
    assert_eq!(queue.kinds("shop")["counters"].len(), 2);
    for kind in 2..MAX_SYNTHESIS_RETAINED_KINDS {
        queue.retain("shop", &format!("kind-{kind}"), KIB, 200);
    }
    assert_eq!(queue.kinds("shop").len(), MAX_SYNTHESIS_RETAINED_KINDS);
    assert!(queue.dropped("shop").is_empty(), "64 kinds fit");
    // The first kind has a new entry, so it is no longer the one that waited longest.
    queue.retain("shop", "tables", KIB, 201);
    queue.retain("shop", "one-more", KIB, 202);
    let kinds = queue.kinds("shop");
    assert_eq!(kinds.len(), MAX_SYNTHESIS_RETAINED_KINDS);
    assert!(!kinds.contains_key("counters"), "the kind whose newest entry is the oldest goes with both versions");
    assert_eq!(kinds["tables"].len(), 2);
    assert_eq!(queue.dropped("shop"), ["counters"]);
    assert_eq!(queue.kinds("orders")["tables"], [other]);
}

#[test]
fn all_entries_together_hold_a_quarter_of_the_queue_and_the_database_that_holds_most_gives_way() {
    let mut queue = Queue::new(OutboxLimits { max_bytes: 40 * MIB, max_captures: 8192 });
    for at in [0, DAY_MS] {
        for (database, kind, size) in
            [("small", "tables", 1), ("small", "indexes", 2), ("large", "tables", 1), ("large", "indexes", 6)]
        {
            queue.retain(database, kind, size * MIB, at);
        }
    }
    for database in ["small", "large"] {
        let kinds = queue.kinds(database);
        assert!(kinds.len() == 2 && kinds.values().all(|versions| versions.len() == 1), "older versions go first");
        assert!(queue.dropped(database).is_empty());
    }
    queue.retain("small", "columns", MIB, DAY_MS);
    assert_eq!(queue.dropped("large"), ["indexes"], "one entry too much costs the largest of the largest");
    assert_eq!((queue.kinds("small").len(), queue.dropped("small").len()), (3, 0));
    let status = queue.journal.status(1, None).unwrap();
    assert_eq!(status.dropped_context, [("large".to_owned(), 1)].into());

    queue.retain("large", "indexes", 5 * MIB, 2 * DAY_MS);
    assert!(queue.dropped("large").is_empty(), "a new entry that fits ends the gap");
    assert_eq!((queue.kinds("large").len(), queue.kinds("small").len()), (2, 3));
}

#[test]
fn the_number_of_entries_has_a_limit_too() {
    let mut queue = Queue::new(OutboxLimits { max_bytes: 1024 * MIB, max_captures: 12 });
    for database in ["a", "b", "c"] {
        queue.retain(database, "tables", KIB, 0);
        queue.retain(database, "tables", KIB, DAY_MS);
    }
    for database in ["a", "b", "c"] {
        assert_eq!(queue.kinds(database)["tables"].len(), 1, "three entries fit, one for each database");
    }
}

#[test]
fn what_nobody_collects_any_more_goes_first_and_its_gap_is_forgotten_after_a_week() {
    let mut queue = Queue::new(OutboxLimits { max_bytes: 40 * MIB, max_captures: 8192 });
    queue.retain("removed", "tables", MIB, 0);
    queue.retain("large", "tables", 6 * MIB, 2 * DAY_MS);
    queue.retain("small", "tables", 3 * MIB, 2 * DAY_MS);
    queue.retain("small", "indexes", MIB, 2 * DAY_MS + 1);
    assert_eq!(queue.dropped("removed"), ["tables"]);
    assert_eq!((queue.kinds("large").len(), queue.kinds("small").len()), (1, 2));
    queue.retain("small", "columns", 5 * MIB, 9 * DAY_MS + 2);
    assert!(queue.dropped("removed").is_empty());
}

/// A queue whose captures that wait for the archive leave no ample room beside four databases with two entries each.
fn crowded() -> Queue {
    let mut queue = Queue::new(OutboxLimits::default());
    for database in 0..4 {
        for (kind, at) in [("columns", 0), ("columns", DAY_MS), ("indexes", DAY_MS), ("tables", DAY_MS)] {
            queue.retain(&format!("database-{database}"), kind, 10 * MIB, at);
        }
    }
    while queue.room().is_ample() {
        queue.write(|tx, sequence| _ = save(tx, sequence, "database-0", 8 * MIB, DAY_MS, false));
    }
    queue
}

#[test]
fn a_queue_near_its_limit_gives_up_old_versions_before_a_new_capture_has_to_wait() {
    let mut queue = crowded();
    let gone = queue.turn();
    assert_eq!(gone.len(), 1, "one old version is enough: {gone:?}");
    queue.evict(&gone);
    assert!(queue.room().is_ample());
    assert!(queue.turn().is_empty());
    // Whatever else fills the queue, these entries make room for as long as there are any.
    let mut refused = 0;
    while !(0..4).all(|database| queue.kinds(&format!("database-{database}")).is_empty()) {
        queue.write(|tx, sequence| _ = save(tx, sequence, "database-0", 8 * MIB, DAY_MS, false));
        let gone = queue.turn();
        queue.evict(&gone);
        refused += u32::from(!queue.room().is_ample());
    }
    assert_eq!(refused, 0);
    let dropped = queue.journal.status(1, None).unwrap().dropped_context;
    assert_eq!(dropped.values().sum::<u32>(), 12, "each of the twelve kinds is counted");
}

#[test]
fn an_archive_that_does_not_answer_costs_one_turn_of_entries_at_most() {
    let mut queue = crowded();
    for _ in 0..40 {
        queue.write(|tx, sequence| _ = save(tx, sequence, "database-0", 8 * MIB, DAY_MS, false));
        queue.turn();
    }
    let kept = (0..4).map(|database| queue.kinds(&format!("database-{database}")).values().flatten().count());
    assert_eq!(kept.sum::<usize>(), 16 - TURN as usize);
}

#[test]
fn an_entry_whose_capture_something_else_holds_or_no_archive_has_makes_no_room() {
    let mut queue = crowded();
    queue.write(|tx, _| {
        tx.db().execute("UPDATE captures SET archive_range=NULL WHERE sequence%2=1", []).unwrap();
        let job = "INSERT INTO diagnostic_pins SELECT 'job',observation_id FROM captures WHERE sequence%2=0";
        tx.db().execute(job, []).unwrap();
    });
    assert!(queue.turn().is_empty());
    assert!((0..4).all(|database| queue.kinds(&format!("database-{database}")).len() == 3));
}
