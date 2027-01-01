use super::*;
use crate::outbox::{
    fixture::{FixtureCaptures, journal},
    records::answers::{self, SavedAnswer},
    repository::CaptureJournal,
};

const VERSION: u32 = 7;
const DATABASE: &str = "orders";
/// The capture of an analysis.
const OUTPUT: &str = "analysis";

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

/// One step of a database that says something new: `open` go on, and `over` has ended with this step.
fn step(journal: &mut Journal, hour: i64, number: u64, open: &[&str], over: Option<&str>) {
    step_in(journal, &format!("step {number}"), hour, number, open, over);
}

/// The capture of a step in which the last news are those of revision `news`.
fn step_in(journal: &mut Journal, capture: &str, hour: i64, news: u64, open: &[&str], over: Option<&str>) {
    let ids: Vec<_> = open.iter().map(|name| id(name)).collect();
    let ended = over.map(|name| (id(name), format!("{name}, as it ended")));
    let mut steps: Vec<_> =
        ids.iter().map(|incident| CaseStep { incident, news: revision(news), over: None, server: None }).collect();
    steps.extend(ended.iter().map(|(incident, episode)| CaseStep {
        incident,
        news: revision(news),
        over: Some(episode),
        server: None,
    }));
    let open = ids.iter().map(String::as_str).collect();
    journal.with_tx(|tx| follow_cases(tx, DATABASE, capture, &open, &steps, &at(hour))).unwrap();
}

fn answered(journal: &mut Journal, incident: &str, number: u64) {
    let (episode_id, answer) = (&*id(incident), &*encode(&incident).unwrap());
    let saved = SavedAnswer { episode_id, revision: number, saved_at: 0, is_open: true, answer, output: OUTPUT };
    journal.with_tx(|tx| answers::save(tx, &saved)).unwrap();
}

/// The analysis of this capture is still to be done.
fn waits_for_analysis(journal: &mut Journal, capture: &str) {
    let job = "INSERT INTO synthesis_jobs VALUES(?1,'policy','{}',NULL,'2030-05-06T00:00:00Z')";
    journal.with_tx(|tx| tx.db().execute(job, [capture]).map(drop).map_err(failed_here!())).unwrap();
}

/// The queue is done with this capture, whatever came of it.
fn is_analyzed(journal: &mut Journal, capture: &str) {
    let done = "DELETE FROM synthesis_jobs WHERE primary_id=?1";
    journal.with_tx(|tx| tx.db().execute(done, [capture]).map(drop).map_err(failed_here!())).unwrap();
}

fn owed(journal: &Journal, incident: &str, capture: &str) -> bool {
    journal.with_conn(|conn| is_owed(conn, &id(incident), capture)).unwrap()
}

/// A read of the history whose own diagnosis is done.
fn read(journal: &mut Journal, name: &str, hour: i64) {
    read_after(journal, name, &[], hour);
}

/// The same for one of the counters, which only says something together with those `before` it.
fn read_after(journal: &mut Journal, name: &str, before: &[String], hour: i64) {
    let add = |tx: &CaptureTx<'_>| {
        tx.db()
            .execute(
                "INSERT INTO diagnostic_inputs(observation_id,controller_version,parent_json,source_json,connection,
                  acknowledged,charged_bytes) VALUES(?1,?2,'{}','{}','fixture',1,0)",
                params![name, VERSION],
            )
            .map_err(failed_here!())?;
        add_later_read(tx, DATABASE, name, before, &at(hour))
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

fn before(journal: &Journal, capture: &str) -> Vec<String> {
    journal.with_conn(|conn| compared_with(conn, capture, 2)).unwrap()
}

/// What such a read says is the difference to the one before it. Its own diagnosis needs that one too, and has it already.
#[test]
fn a_read_of_the_counters_is_kept_with_the_one_before_it() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    answered(&mut journal, "wait", 1);
    assert!(before(&journal, "counters").is_empty());
    journal.with_tx(|tx| capture_journal::pin(tx, "input:counters", "earlier")).unwrap();
    let earlier = before(&journal, "counters");
    assert_eq!(earlier, ["earlier"], "it waits for its own diagnosis");
    read_after(&mut journal, "counters", &earlier, 0);
    journal.with_tx(|tx| capture_journal::unpin_owner(tx, "input:counters")).unwrap();
    assert_eq!((before(&journal, "counters"), held(&journal)), (earlier, vec!["earlier".into(), "counters".into()]));
    assert!(next(&journal).unwrap().is_compared);

    read(&mut journal, "history", 0);
    assert!(before(&journal, "history").is_empty());
    compare_all(&mut journal, 0);
    assert_eq!(held(&journal), ["history"], "nobody needs the counters any more");
    assert!(!next(&journal).unwrap().is_compared);
}

#[test]
fn a_read_of_the_counters_passes_by_an_incident_to_which_nothing_happened_for_an_hour() {
    for (read_at, compared) in [(1, vec!["new", "old"]), (2, vec!["new"])] {
        let root = tempfile::tempdir().unwrap();
        let mut journal = journal(root.path(), 1 << 30);
        step(&mut journal, 0, 1, &["old"], None);
        answered(&mut journal, "old", 1);
        let (old, new) = (id("old"), id("new"));
        let steps = [CaseStep::<String> { incident: &new, news: EpisodeRevision::FIRST, over: None, server: None }];
        let open = BTreeSet::from([old.as_str(), new.as_str()]);
        journal.with_tx(|tx| follow_cases(tx, DATABASE, "step 2", &open, &steps, &at(1))).unwrap();
        answered(&mut journal, "new", 1);
        read_after(&mut journal, "counters", &["earlier".into()], read_at);
        let counters = next(&journal).unwrap();
        journal.with_tx(|tx| pass_by_older(tx, &counters)).unwrap();
        let waits = |journal: &Journal| waiting(journal).into_iter().map(|(incident, _)| incident).collect::<Vec<_>>();
        assert_eq!(waits(&journal), compared, "at {read_at}");

        // A later read of the history can still say more about both.
        compare_all(&mut journal, read_at);
        read(&mut journal, "history", read_at);
        assert_eq!(waits(&journal), ["new", "old"], "at {read_at}");
    }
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

/// Such a step isn't analyzed. The answer before it still says all that anybody knows.
#[test]
fn a_step_that_says_nothing_new_leaves_its_incident_to_the_next_read() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    answered(&mut journal, "wait", 1);
    step_in(&mut journal, "silent", 1, 1, &["wait"], None);
    read(&mut journal, "first", 1);
    assert_eq!(waiting(&journal), [("wait".to_owned(), None)]);
}

#[test]
fn a_step_that_says_nothing_new_goes_out_only_if_the_last_news_reach_nobody() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    assert!(owed(&journal, "wait", "silent"), "nobody knows of it, so nobody knows what was told");
    step(&mut journal, 0, 1, &["wait"], None);
    waits_for_analysis(&mut journal, "step 1");
    step_in(&mut journal, "silent", 1, 1, &["wait"], None);
    assert!(!owed(&journal, "wait", "silent"), "the news are still to come");
    assert!(owed(&journal, "wait", "step 1"), "they are in this one");

    is_analyzed(&mut journal, "step 1");
    assert!(owed(&journal, "wait", "silent"), "their analysis failed");
    answered(&mut journal, "wait", 1);
    assert!(!owed(&journal, "wait", "silent"));
    let answer_only = |tx: &CaptureTx<'_>| answers::make_room(tx, answers::charged_bytes(tx)? - 1);
    journal.with_tx(answer_only).unwrap();
    assert!(!owed(&journal, "wait", "silent"), "whoever read it still has it");

    journal.with_tx(|tx| answers::output_is_lost(tx, "another analysis")).unwrap();
    assert!(!owed(&journal, "wait", "silent"));
    journal.with_tx(|tx| answers::output_is_lost(tx, OUTPUT)).unwrap();
    assert!(owed(&journal, "wait", "silent"), "no reader ever got it");

    answered(&mut journal, "wait", 2);
    assert!(!owed(&journal, "wait", "silent"), "a later step says the same and more");
    step(&mut journal, 2, 3, &["wait"], None);
    assert!(owed(&journal, "wait", "later"));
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
    answered(&mut journal, "other", 2);
    read(&mut journal, "first", 1);
    assert_eq!((is_kept(&journal, "wait"), is_kept(&journal, "other")), (false, true));
    assert_eq!(waiting(&journal), [("other".to_owned(), None)]);
}

#[test]
fn an_incident_of_another_database_stays() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    answered(&mut journal, "wait", 1);
    let other = id("elsewhere");
    let steps = [CaseStep::<String> { incident: &other, news: EpisodeRevision::FIRST, over: None, server: None }];
    let open = BTreeSet::from([other.as_str()]);
    journal.with_tx(|tx| follow_cases(tx, "archive", "elsewhere", &open, &steps, &at(1))).unwrap();
    read(&mut journal, "first", 1);
    assert_eq!(waiting(&journal), [("wait".to_owned(), None)]);
}

#[test]
fn a_very_large_incident_isnt_kept_after_its_end() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["wait"], None);
    let (incident, episode) = (id("wait"), "x".repeat(MAX_EPISODE_BYTES + 1));
    let steps = [CaseStep { incident: &incident, news: revision(2), over: Some(&episode), server: None }];
    journal.with_tx(|tx| follow_cases(tx, DATABASE, "step 2", &BTreeSet::new(), &steps, &at(1))).unwrap();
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
                    "INSERT INTO diagnostic_cases(incident,controller_key,changed_at,revision,episode,news_in)
                     VALUES(?1,?2,?3,1,'\"end\"','filler')",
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
fn the_newest_answers_of_a_database_or_of_its_server_are_found_by_their_time() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    step(&mut journal, 0, 1, &["early", "late", "silent"], Some("over"));
    let answer = |journal: &mut Journal, incident: &str, hour: i64| {
        let (episode_id, answer) = (&*id(incident), &*encode(&incident).unwrap());
        let saved_at = at(hour).datetime().timestamp();
        let saved = SavedAnswer { episode_id, revision: 1, saved_at, is_open: true, answer, output: OUTPUT };
        journal.with_tx(|tx| answers::save(tx, &saved)).unwrap();
    };
    let on = |journal: &mut Journal, key: &str, incident: &str, server: &str| {
        let incident = id(incident);
        let (news, server) = (EpisodeRevision::FIRST, Some(server.to_owned()));
        let steps = [CaseStep::<String> { incident: &incident, news, over: None, server }];
        let open = BTreeSet::from([incident.as_str()]);
        journal.with_tx(|tx| follow_cases(tx, key, "step 1", &open, &steps, &at(0))).unwrap();
    };
    on(&mut journal, "archive", "in the archive", "one server");
    on(&mut journal, "billing", "in billing", "another server");
    for (incident, hour) in [("early", 1), ("over", 2), ("late", 3), ("in the archive", 4), ("in billing", 5)] {
        answer(&mut journal, incident, hour);
    }
    let of = |key: &str, server: &str, hour, most| {
        journal.with_conn(|conn| answers_since::<String>(conn, key, server, &at(hour), most)).unwrap()
    };
    let since = |key: &str, hour, most| of(key, "", hour, most);
    assert_eq!(since(DATABASE, 1, 9), ["late", "over", "early"]);
    assert_eq!(since(DATABASE, 2, 9), ["late", "over"], "from this time on");
    assert_eq!(since(DATABASE, 1, 1), ["late"], "the newest ones");
    assert!(since("customers", 0, 9).is_empty() && since(DATABASE, 4, 9).is_empty());
    assert_eq!(of("the log", "one server", 0, 9), ["in the archive"], "a log is about all databases of its server");
    assert_eq!(of(DATABASE, "one server", 3, 9), ["in the archive", "late"]);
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
