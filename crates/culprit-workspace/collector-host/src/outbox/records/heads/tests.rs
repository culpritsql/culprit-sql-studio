use super::*;
use crate::outbox::{
    fixture::FixtureCaptures,
    records::registration::MAX_SYNTHESIS_RETAINED_VERSIONS,
    repository::{CaptureJournal, encode},
    room::{Contents, Kept},
};
use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
use culprit_protocol::{CapturedRange, OutboxCaptureState, SourceWorkState, TelemetryRange};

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
/// What the machines below a server had left. Only an incident asks for an old one.
const NODES: &str = "nodes";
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

    /// Incidents need these entries, the most important one first.
    fn need(&mut self, database: &str, ids: &[String]) {
        let entries = self.journal.with_conn(|conn| select(conn, database)).unwrap();
        let entry = |id: &String| entries.iter().find(|head| head.capture.capture.observation_id == *id).unwrap();
        let keys = ids.iter().map(|id| entry(id).capture.key().unwrap()).collect::<Vec<_>>();
        self.write(|tx, _| keep_for_incidents(tx, database, &keys).unwrap());
    }

    /// The kinds that the analysis of the next capture of this database misses.
    fn dropped(&self, database: &str) -> Vec<String> {
        self.missed_by(database, self.sequence + 1)
    }

    fn missed_by(&self, database: &str, sequence: i64) -> Vec<String> {
        self.journal.with_conn(|conn| dropped(conn, database, &reference(database, sequence))).unwrap()
    }

    fn room(&self) -> QueueRoom {
        let contents = self.journal.contents(1).unwrap();
        assert_eq!(
            contents,
            self.journal.with_conn(|conn| Contents::count(conn, 1)).unwrap(),
            "it was counted before a write"
        );
        QueueRoom::of(contents, self.journal.limits(), Kept::default())
    }

    /// One turn of the worker that empties the queue, up to the point where the archive has to answer.
    fn turn(&mut self) -> Vec<String> {
        let room = self.room();
        if !room.is_ample() {
            self.write(|tx, _| make_room(tx, &room, TURN).unwrap());
        }
        self.journal.next_eviction(TURN).unwrap().into_iter().map(|capture| capture.observation_id).collect()
    }

    /// Its analysis still waits. `plan` is what the analysis has chosen to read.
    fn wait_for_analysis(&mut self, id: &str, plan: Option<&str>) {
        self.write(|tx, _| enroll(tx, id, plan));
    }

    fn analyzed(&mut self, id: &str) {
        self.write(|tx, _| {
            assert_eq!(tx.db().execute("DELETE FROM synthesis_jobs WHERE primary_id=?1", [id]).unwrap(), 1);
        });
    }

    /// Captures of one kind in turn, none of them analyzed yet.
    fn retain_waiting<const N: usize>(&mut self, database: &str, kind: &str) -> [String; N] {
        std::array::from_fn(|nth| {
            let mut id = String::new();
            self.write(|tx, sequence| {
                let at = i64::try_from(nth).unwrap();
                id = save(tx, sequence, database, KIB, at, true);
                enroll(tx, &id, None);
                keep(tx, *sequence, database, kind, at);
            });
            id
        })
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

fn enroll(tx: &CaptureTx<'_>, id: &str, plan: Option<&str>) {
    let job = "INSERT INTO synthesis_jobs VALUES(?1,'policy','{}',?2,'2026-01-01T00:00:00Z')";
    tx.db().execute(job, params![id, plan]).unwrap();
}

fn id_of(sequence: i64) -> String {
    format!("{sequence:032x}")
}

fn reference(database: &str, sequence: i64) -> DiagnosticCaptureRef {
    let id = id_of(sequence);
    let revision =
        CaptureRevision { outbox_id: "a".repeat(32), owner_epoch: "1".into(), sequence: sequence.to_string() };
    DiagnosticCaptureRef {
        manifest_sha256: digest(id.as_bytes()).into(),
        capture: CaptureIdentity { observation_id: id, revision: Some(revision) },
        source_scope_id: digest(database.as_bytes()),
    }
}

fn save(tx: &CaptureTx<'_>, sequence: &mut i64, database: &str, bytes: u64, at: i64, archived: bool) -> String {
    *sequence += 1;
    let id = id_of(*sequence);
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
    keep(tx, *sequence, database, kind, at);
    id
}

fn keep(tx: &CaptureTx<'_>, sequence: i64, database: &str, kind: &str, at: i64) {
    keep_of(tx, sequence, database, kind, at, None);
}

fn keep_of(tx: &CaptureTx<'_>, sequence: i64, database: &str, kind: &str, at: i64, server: Option<&str>) {
    let capture = reference(database, sequence);
    let (from, until) = (at.to_string(), at.to_string());
    let (goes_first, server) = (kind == TEXTS, server.map(str::to_owned));
    let head = ContextHead { capture, source: "{}".into(), from, until, family: kind.into(), goes_first, server };
    let versions = match kind {
        TEXTS => Versions::Newest(1),
        NODES => Versions::Newest(MAX_SYNTHESIS_RETAINED_VERSIONS),
        _ => Versions::Compared(MAX_SYNTHESIS_RETAINED_VERSIONS),
    };
    retain(tx, head, database, versions).unwrap();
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

/// The statements of each database have a list of their own. An analysis of the server asks for all of them together.
#[test]
fn what_one_server_counted_is_found_in_the_lists_of_all_its_databases() {
    let mut queue = Queue::new(OutboxLimits::default());
    let counted = [("orders", Some("first")), ("billing", Some("first")), ("stock", Some("second")), ("log", None)];
    let [orders, billing, stock, _] = counted.map(|(database, server)| {
        let mut id = String::new();
        queue.write(|tx, sequence| {
            id = save(tx, sequence, database, KIB, 0, true);
            keep_of(tx, *sequence, database, "statements", 0, server);
        });
        id
    });
    let of = |server: &str| {
        let heads = queue.journal.with_conn(|conn| of_server(conn, server)).unwrap();
        let ids = heads.into_iter().map(|head| {
            assert_eq!(head.server.as_deref(), Some(server));
            head.capture.capture.observation_id
        });
        ids.collect::<Vec<_>>()
    };
    assert_eq!(of("first"), [billing, orders.clone()], "the newest first");
    assert_eq!(of("second"), [stock]);
    assert_eq!(queue.kinds("orders")["statements"], [orders], "its own list has only its own");
}

#[test]
fn the_room_is_counted_again_after_any_other_connection_has_written() {
    let mut queue = Queue::new(OutboxLimits::default());
    let id = queue.retain("orders", TEXTS, KIB, 0);
    let before = queue.journal.contents(1).unwrap();
    queue.room();
    let other = rusqlite::Connection::open(queue._root.path().join("journal.sqlite3")).unwrap();
    let added = other.execute("UPDATE captures SET charged_bytes=charged_bytes+1 WHERE observation_id=?1", [&id]);
    assert_eq!(added.unwrap(), 1);
    assert_ne!(queue.journal.contents(1).unwrap(), before);
    queue.room();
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

/// A setting that changed between the second and the third capture was never reported, because the fifth had pushed the
/// second one out before anybody compared the two.
#[test]
fn a_collector_that_is_behind_keeps_what_each_waiting_analysis_compares_with() {
    let mut queue = Queue::new(OutboxLimits::default());
    let [first, second, third, fourth, fifth] = queue.retain_waiting("shop", "settings");
    let newest_first = |ids: &[&String]| ids.iter().map(|id| id.to_string()).collect::<Vec<_>>();
    assert_eq!(queue.kinds("shop")["settings"], newest_first(&[&fifth, &fourth, &third, &second, &first]));

    for done in [&first, &second, &third] {
        queue.analyzed(done);
    }
    let sixth = queue.retain("shop", "settings", KIB, 5);
    let still_compared = newest_first(&[&sixth, &fifth, &fourth, &third]);
    assert_eq!(queue.kinds("shop")["settings"], still_compared, "the fourth is compared with the third");

    for done in [&fourth, &fifth] {
        queue.analyzed(done);
    }
    let seventh = queue.retain("shop", "settings", KIB, 6);
    assert_eq!(queue.kinds("shop")["settings"], newest_first(&[&seventh, &sixth]), "nothing waits any more");
}

#[test]
fn a_waiting_analysis_keeps_the_one_entry_of_another_kind_that_it_reads() {
    let mut queue = Queue::new(OutboxLimits::default());
    let tables = [0, 1].map(|at| queue.retain("shop", "tables", KIB, at));
    let [_, indexes] = [2, 3].map(|at| queue.retain("shop", "indexes", KIB, at));
    queue.wait_for_analysis(&indexes, None);
    // The usual round: a new capture of the tables while the one before it is still being analyzed takes no extra room.
    let newer = queue.retain("shop", "tables", KIB, 4);
    assert_eq!(queue.kinds("shop")["tables"], [newer.clone(), tables[1].clone()]);
    let newest = queue.retain("shop", "tables", KIB, 5);
    assert_eq!(queue.kinds("shop")["tables"], [newest, newer, tables[1].clone()]);
}

#[test]
fn only_an_analysis_that_reads_from_the_same_database_and_has_not_chosen_yet_keeps_an_old_entry() {
    let mut queue = Queue::new(OutboxLimits::default());
    let old = queue.retain("shop", "settings", KIB, 0);
    let elsewhere = queue.retain("orders", "settings", KIB, 1);
    queue.wait_for_analysis(&elsewhere, None);
    // What a plan names is held by the analysis itself.
    queue.wait_for_analysis(&old, Some("{}"));
    let texts = queue.retain("shop", TEXTS, KIB, 2);
    queue.wait_for_analysis(&texts, None);
    let [newer, newest] = [3, 4].map(|at| queue.retain("shop", "settings", KIB, at));
    assert_eq!(queue.kinds("shop")["settings"], [newest, newer, old], "the texts were saved after the first settings");
    let newest_texts = queue.retain("shop", TEXTS, KIB, 5);
    assert_eq!(queue.kinds("shop")[TEXTS], [newest_texts], "an analysis takes newer texts as well");
    queue.analyzed(&texts);
    let last = queue.retain("shop", "settings", KIB, 6);
    assert_eq!(queue.kinds("shop")["settings"].len(), 2);
    assert_eq!(queue.kinds("shop")["settings"][0], last);
}

#[test]
fn an_entry_that_an_incident_needs_stays_until_none_needs_it_any_more() {
    let mut queue = Queue::new(OutboxLimits::default());
    let [first, second] = [0, 1].map(|at| queue.retain("shop", NODES, KIB, at));
    queue.need("shop", std::slice::from_ref(&first));
    let [third, fourth] = [2, 3].map(|at| queue.retain("shop", NODES, KIB, at));
    assert_eq!(queue.kinds("shop")[NODES], [fourth.clone(), third.clone(), first.clone()], "{second} is no longer new");

    queue.wait_for_analysis(&third, None);
    queue.need("shop", &[]);
    let fifth = queue.retain("shop", NODES, KIB, 4);
    assert_eq!(queue.kinds("shop")[NODES], [fifth, fourth], "a waiting analysis of something else doesn't need one");
}

#[test]
fn incidents_keep_only_so_many_entries_and_the_least_important_ones_go() {
    let mut queue = Queue::new(OutboxLimits::default());
    let mut read = Vec::new();
    for at in 0..MAX_NEEDED as i64 + 8 {
        let newest_first = queue.kinds("shop").remove(NODES).unwrap_or_default();
        queue.need("shop", &newest_first);
        read.insert(0, queue.retain("shop", NODES, KIB, at));
    }
    assert_eq!(queue.kinds("shop")[NODES], read[..=MAX_NEEDED], "the new one comes on top of the limit");
}

#[test]
fn what_an_incident_needs_goes_last_when_the_room_is_short() {
    let mut queue = Queue::new(OutboxLimits { max_bytes: 1024 * MIB, max_captures: 12 });
    let [needed, _] = [0, 1].map(|at| queue.retain("shop", NODES, KIB, at));
    queue.need("shop", std::slice::from_ref(&needed));
    let newest = queue.retain("shop", NODES, KIB, 2);
    let tables = queue.retain("shop", "tables", KIB, 3);
    let of = |queue: &Queue, kind: &str| queue.kinds("shop").remove(kind).unwrap_or_default();
    assert_eq!(
        of(&queue, NODES),
        [newest, needed.clone()],
        "three of twelve fit, and the old one that nobody needs goes"
    );
    let settings = queue.retain("shop", "settings", KIB, 4);
    assert_eq!(
        (of(&queue, NODES), of(&queue, "tables"), of(&queue, "settings")),
        (vec![needed], vec![tables], vec![settings])
    );
}

#[test]
fn old_entries_that_an_analysis_waits_for_still_go_first_when_the_room_is_short() {
    let mut queue = Queue::new(OutboxLimits { max_bytes: 1024 * MIB, max_captures: 12 });
    let settings: [String; 3] = queue.retain_waiting("shop", "settings");
    assert_eq!(queue.kinds("shop")["settings"].len(), 3, "three of twelve fit");
    let tables = queue.retain("shop", "tables", KIB, 3);
    let kinds = queue.kinds("shop");
    assert_eq!((kinds["settings"][0].clone(), kinds["tables"][0].clone()), (settings[2].clone(), tables));
    assert_eq!(kinds["settings"].len(), 2);
}

/// Silence would read as "nothing changed".
#[test]
fn an_analysis_whose_earlier_entry_had_to_go_says_so_and_no_other_one_does() {
    let mut queue = Queue::new(OutboxLimits { max_bytes: 1024 * MIB, max_captures: 12 });
    let settings: [String; 3] = queue.retain_waiting("shop", "settings");
    queue.retain("shop", "tables", KIB, 3);
    let missed = |queue: &Queue| [1, 2, 3, 4, 5].map(|sequence| queue.missed_by("shop", sequence).len());
    assert_eq!(missed(&queue), [0, 1, 0, 0, 0], "only the second would have been compared with the first");
    assert_eq!(queue.missed_by("shop", 2), ["settings"]);
    assert!(queue.journal.status(1, None).unwrap().dropped_context.is_empty(), "the next analysis has all it needs");

    queue.analyzed(&settings[1]);
    queue.retain("shop", "settings", KIB, 4);
    assert_eq!(missed(&queue), [0, 0, 1, 0, 0], "the third still waits, and now the second had to go");

    queue.analyzed(&settings[2]);
    queue.retain("shop", "settings", KIB, 5);
    assert_eq!(missed(&queue), [0; 5], "nobody asks for them any more");
}

/// The newest settings leave, and the next ones have nothing to be compared with.
#[test]
fn the_first_capture_after_a_gap_says_that_it_could_not_be_compared() {
    let mut queue = Queue::new(OutboxLimits { max_bytes: 40 * MIB, max_captures: 8192 });
    queue.retain("shop", "settings", 6 * MIB, 0);
    queue.retain("shop", "tables", 5 * MIB, 0);
    assert_eq!(queue.dropped("shop"), ["settings"]);
    let [first, second] = queue.retain_waiting("shop", "settings");
    assert_eq!((queue.missed_by("shop", 3), queue.missed_by("shop", 4)), (vec!["settings".to_owned()], vec![]));
    assert!(queue.dropped("shop").is_empty() && queue.journal.status(1, None).unwrap().dropped_context.is_empty());
    queue.analyzed(&first);
    queue.retain("shop", "settings", KIB, 2);
    assert!(queue.missed_by("shop", 3).is_empty());
    queue.analyzed(&second);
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

/// The copy of the name in the list is wrong. Whoever reads the list still has to say which capture an entry is about.
#[test]
fn an_entry_whose_name_is_damaged_has_the_name_that_the_queue_itself_knows() {
    let mut queue = Queue::new(OutboxLimits::default());
    let first = queue.retain("sales", "tables", KIB, 0);
    let second = queue.retain("sales", "indexes", KIB, 0);
    let names = |queue: &Queue| {
        let heads = queue.journal.with_conn(|conn| select(conn, "sales")).unwrap();
        heads.into_iter().map(|head| head.capture).collect::<Vec<_>>()
    };
    let whole = names(&queue);
    let of_another = encode(&whole[0]).unwrap();
    // The queue knows a finished capture by its own row.
    let finished = whole.iter().find(|name| name.capture.observation_id == first).unwrap().clone();
    let range = CapturedRange { scope_id: finished.source_scope_id, range: TelemetryRange::Current };
    queue.write(|tx, _| {
        let finish = "UPDATE captures SET manifest_sha=?1,range_json=?2 WHERE observation_id=?3";
        let columns = params![finished.manifest_sha256.as_str(), encode(&range).unwrap(), first];
        assert_eq!(tx.db().execute(finish, columns).unwrap(), 1);
    });
    for damaged in ["{}", "", of_another.as_str()] {
        queue.write(|tx, _| {
            let change = "UPDATE synthesis_context_heads SET capture_json=?1 WHERE observation_id=?2";
            assert_eq!(tx.db().execute(change, params![damaged, first]).unwrap(), 1);
        });
        assert_eq!(names(&queue), whole, "{damaged}");
    }
    assert_eq!(whole.iter().map(|name| &name.capture.observation_id).collect::<Vec<_>>(), [&second, &first]);
}
