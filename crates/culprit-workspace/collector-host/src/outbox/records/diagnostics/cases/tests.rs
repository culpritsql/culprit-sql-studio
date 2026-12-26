use super::*;
use crate::outbox::{
    fixture::{FixtureCaptures, journal},
    records::answers::{self, SavedAnswer},
    repository::CaptureJournal,
};

const VERSION: u32 = 7;
const DATABASE: &str = "orders";

type Journal = CaptureJournal<FixtureCaptures>;

fn at(hour: i64) -> UtcInstant {
    let (day, hour) = (6 + hour / 24, hour % 24);
    UtcInstant::parse(&format!("2030-05-{day:02}T{hour:02}:00:00Z")).unwrap()
}

fn id(name: &str) -> String {
    culprit_model::Digest::json(&name).unwrap().as_str().to_owned()
}

fn revision(number: u64) -> EpisodeRevision {
    (1..number).fold(EpisodeRevision::FIRST, |revision, _| revision.checked_next().unwrap())
}

/// One step of a database: `open` go on, and `over` has ended with this step.
fn step(journal: &mut Journal, hour: i64, number: u64, open: &[&str], over: Option<&str>) {
    let ids: Vec<_> = open.iter().map(|name| id(name)).collect();
    let ended = over.map(|name| (id(name), format!("{name}, as it ended")));
    let mut steps: Vec<_> =
        ids.iter().map(|incident| CaseStep { incident, revision: revision(number), over: None }).collect();
    steps.extend(ended.iter().map(|(incident, episode)| CaseStep {
        incident,
        revision: revision(number),
        over: Some(episode),
    }));
    let open = ids.iter().map(String::as_str).collect();
    journal.with_tx(|tx| follow_cases(tx, DATABASE, &open, &steps, &at(hour))).unwrap();
}

fn answered(journal: &mut Journal, incident: &str, number: u64) {
    let (episode_id, answer) = (&*id(incident), &*encode(&incident).unwrap());
    journal
        .with_tx(|tx| {
            answers::save(tx, &SavedAnswer { episode_id, revision: number, saved_at: 0, is_open: true, answer })
        })
        .unwrap();
}

/// A read of the history whose own diagnosis is done.
fn read(journal: &mut Journal, name: &str, hour: i64) {
    let add = |tx: &CaptureTx<'_>| {
        tx.db()
            .execute(
                "INSERT INTO diagnostic_inputs(observation_id,controller_version,parent_json,source_json,connection,
                  acknowledged,charged_bytes) VALUES(?1,?2,'{}','{}','fixture',1,0)",
                params![name, VERSION],
            )
            .map_err(failed_here!())?;
        add_later_read(tx, DATABASE, name, &at(hour))
    };
    journal.with_tx(add).unwrap();
}

fn next(journal: &Journal) -> Option<LaterRead> {
    journal.with_conn(|conn| next_later_read(conn, VERSION, &[])).unwrap()
}

/// What was said about the incidents that wait for the next read, each with its end.
fn waiting(journal: &Journal) -> Vec<(String, Option<String>)> {
    let Some(read) = next(journal) else { return vec![] };
    let cases = journal.with_conn(|conn| cases_to_compare::<String, String>(conn, &read, 32)).unwrap();
    cases.into_iter().map(|case| (case.answer, case.over)).collect()
}

fn compare_all(journal: &mut Journal, hour: i64) {
    let read = next(journal).unwrap();
    let ids: Vec<_> = waiting(journal).into_iter().map(|(incident, _)| id(&incident)).collect();
    journal.with_tx(|tx| compared(tx, &read, ids.iter().map(String::as_str), &at(hour))).unwrap();
}

fn held(journal: &Journal) -> Vec<String> {
    let query = "SELECT observation_id FROM diagnostic_pins WHERE substr(owner,1,11)='later-read:' ORDER BY rowid";
    let ids = |conn: &JournalRead<'_>| {
        let mut query = conn.db().prepare(query).map_err(failed_here!())?;
        query.query_map([], |row| row.get(0)).and_then(Iterator::collect).map_err(failed_here!())
    };
    journal.with_conn(ids).unwrap()
}

/// Whether anything is known of it.
fn is_kept(journal: &Journal, incident: &str) -> bool {
    let count = "SELECT count(*) FROM diagnostic_cases WHERE incident=?1";
    let count = |conn: &JournalRead<'_>| {
        conn.db().query_row(count, [id(incident)], |row| row.get::<_, i64>(0)).map_err(failed_here!())
    };
    journal.with_conn(count).unwrap() == 1
}

fn ended(journal: &Journal, incident: &str) -> Option<String> {
    journal.with_conn(|conn| closed_case(conn, &id(incident))).unwrap()
}

#[test]
fn an_incident_waits_for_the_read_that_comes_after_it() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    answered(&mut journal, "wait", 1);
    assert_eq!(next(&journal), None);
    read(&mut journal, "first", 1);
    assert_eq!(waiting(&journal), [("wait".to_owned(), None)]);
    compare_all(&mut journal, 1);
    assert_eq!(next(&journal), None);
    // It says nothing twice, but the next one can say more.
    read(&mut journal, "second", 2);
    assert_eq!(next(&journal).unwrap().observation_id, "second");
}

#[test]
fn a_database_whose_last_read_failed_waits_for_its_pause() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    answered(&mut journal, "wait", 1);
    read(&mut journal, "first", 1);
    let next = |resting: &str| journal.with_conn(|conn| next_later_read(conn, VERSION, &[resting.into()])).unwrap();
    assert_eq!(next("fixture"), None);
    assert_eq!(next("another").unwrap().connection, "fixture");
}

#[test]
fn an_incident_finds_the_newest_read_when_it_opens() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    for (hour, name) in [(1, "first"), (2, "second")] {
        read(&mut journal, name, hour);
    }
    assert_eq!(held(&journal), ["second"]);
    step(&mut journal, 3, 1, &["wait"], None);
    assert_eq!(next(&journal), None, "nothing was said about it yet");
    answered(&mut journal, "wait", 1);
    assert_eq!(next(&journal).unwrap().observation_id, "second");
}

#[test]
fn a_read_stays_until_every_incident_was_compared_with_it() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait", "other"], None);
    answered(&mut journal, "wait", 1);
    read(&mut journal, "first", 0);
    read(&mut journal, "second", 0);
    assert_eq!(held(&journal), ["first", "second"]);
    compare_all(&mut journal, 0);
    // The other one still gets its first answer.
    assert_eq!((next(&journal).unwrap().observation_id.as_str(), held(&journal).len()), ("second", 2));
    answered(&mut journal, "other", 1);
    assert_eq!(waiting(&journal), [("other".to_owned(), None)]);
    compare_all(&mut journal, 0);
    assert_eq!(held(&journal), ["second"]);
}

#[test]
fn an_incident_without_an_answer_doesnt_hold_a_read_for_long() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["silent"], None);
    read(&mut journal, "first", 1);
    read(&mut journal, "second", 1);
    assert_eq!(held(&journal), ["first", "second"]);
    read(&mut journal, "third", 2);
    assert_eq!(held(&journal), ["third"]);
}

#[test]
fn only_the_answer_about_the_last_revision_is_compared() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    read(&mut journal, "first", 0);
    answered(&mut journal, "wait", 1);
    step(&mut journal, 0, 2, &["wait"], None);
    assert_eq!(next(&journal), None, "its second revision isn't analyzed yet");
    answered(&mut journal, "wait", 2);
    assert_eq!(waiting(&journal), [("wait".to_owned(), None)]);
}

#[test]
fn an_incident_whose_answer_had_to_make_room_isnt_compared() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    answered(&mut journal, "wait", 1);
    read(&mut journal, "first", 0);
    assert_eq!(waiting(&journal), [("wait".to_owned(), None)]);
    let answer_only = |tx: &CaptureTx<'_>| answers::make_room(tx, answers::charged_bytes(tx)? - 1);
    journal.with_tx(answer_only).unwrap();
    let last = journal.with_conn(|conn| answers::read(conn, &id("wait"))).unwrap();
    assert_eq!((last, next(&journal)), (Some(LastAnswer::NotKept), None));
}

#[test]
fn an_incident_that_is_over_can_get_a_better_answer_for_a_day() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    answered(&mut journal, "wait", 1);
    step(&mut journal, 1, 2, &[], Some("wait"));
    answered(&mut journal, "wait", 2);
    let end = Some("wait, as it ended".to_owned());
    assert_eq!(ended(&journal, "wait"), end);
    read(&mut journal, "first", 25);
    assert_eq!(waiting(&journal), [("wait".to_owned(), end)]);
    read(&mut journal, "second", 26);
    assert!(!is_kept(&journal, "wait"));
    assert_eq!(held(&journal), ["second"]);
}

#[test]
fn an_incident_that_goes_on_is_never_too_old() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    answered(&mut journal, "wait", 1);
    read(&mut journal, "first", 100);
    assert_eq!(waiting(&journal), [("wait".to_owned(), None)]);
}

#[test]
fn nothing_is_kept_of_an_incident_that_left_without_an_end() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait", "other"], None);
    answered(&mut journal, "wait", 1);
    answered(&mut journal, "other", 1);
    step(&mut journal, 1, 2, &["other"], None);
    read(&mut journal, "first", 1);
    assert_eq!(waiting(&journal), [("other".to_owned(), None)]);
}

#[test]
fn an_incident_of_another_database_stays() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    answered(&mut journal, "wait", 1);
    let other = id("elsewhere");
    let steps = [CaseStep::<String> { incident: &other, revision: EpisodeRevision::FIRST, over: None }];
    let open = BTreeSet::from([other.as_str()]);
    journal.with_tx(|tx| follow_cases(tx, "archive", &open, &steps, &at(1))).unwrap();
    read(&mut journal, "first", 1);
    assert_eq!(waiting(&journal), [("wait".to_owned(), None)]);
}

#[test]
fn a_very_large_incident_isnt_kept_after_its_end() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    let (incident, episode) = (id("wait"), "x".repeat(MAX_EPISODE_BYTES + 1));
    let steps = [CaseStep { incident: &incident, revision: revision(2), over: Some(&episode) }];
    journal.with_tx(|tx| follow_cases(tx, DATABASE, &BTreeSet::new(), &steps, &at(1))).unwrap();
    assert_eq!(ended(&journal, "wait"), None);
}

#[test]
fn incidents_that_are_over_go_first_when_there_are_too_many() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    step(&mut journal, 5, 1, &["wait"], Some("newer"));
    let fill = |tx: &CaptureTx<'_>| {
        for number in 0..MAX_CASES - 2 {
            tx.db()
                .execute(
                    "INSERT INTO diagnostic_cases(incident,controller_key,changed_at,revision,episode)
                     VALUES(?1,?2,?3,1,'\"end\"')",
                    params![format!("filler {number}"), DATABASE, millis(&at(4))],
                )
                .map_err(failed_here!())?;
        }
        Ok(())
    };
    journal.with_tx(fill).unwrap();
    step(&mut journal, 5, 1, &["wait"], Some("newest"));
    let count = |conn: &JournalRead<'_>| {
        let count = "SELECT count(*) FROM diagnostic_cases";
        conn.db().query_row(count, [], |row| row.get::<_, i64>(0)).map_err(failed_here!())
    };
    assert_eq!(journal.with_conn(count).unwrap(), MAX_CASES);
    assert!(is_kept(&journal, "wait"), "it's the oldest, but it goes on");
    assert!(ended(&journal, "newer").is_some() && ended(&journal, "newest").is_some());
}

#[test]
fn a_read_that_the_queue_needs_the_room_of_is_gone() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    answered(&mut journal, "wait", 1);
    read(&mut journal, "first", 1);
    read(&mut journal, "second", 1);
    journal.with_tx(|tx| discard(tx, "first")).unwrap();
    assert_eq!((next(&journal).unwrap().observation_id.as_str(), held(&journal)), ("second", vec!["second".into()]));
    journal.with_tx(release_open_incidents).unwrap();
    assert_eq!((next(&journal), held(&journal)), (None, vec![]));
}

#[test]
fn what_is_kept_counts_as_used_room() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let used = |journal: &Journal| journal.with_conn(charged_bytes).unwrap();
    let before = used(&journal);
    step(&mut journal, 0, 1, &[], Some("wait"));
    assert_eq!(used(&journal), before + encode(&"wait, as it ended").unwrap().len() as u64);
}
