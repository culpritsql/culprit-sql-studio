use super::*;
use crate::outbox::{
    fixture::{FixtureCaptures, journal},
    repository::CaptureJournal,
};

type Journal = CaptureJournal<FixtureCaptures>;

fn saved<'a>(episode_id: &'a str, revision: u64, saved_at: i64, answer: &'a str) -> SavedAnswer<'a> {
    SavedAnswer { episode_id, revision, saved_at, is_open: false, answer, output: "analysis" }
}

fn open<'a>(episode_id: &'a str, saved_at: i64, answer: &'a str) -> SavedAnswer<'a> {
    SavedAnswer { is_open: true, ..saved(episode_id, 1, saved_at, answer) }
}

fn write(journal: &mut Journal, answers: &[SavedAnswer<'_>]) {
    journal.with_tx(|tx| answers.iter().try_for_each(|answer| save(tx, answer))).unwrap();
}

fn left(journal: &Journal) -> [Option<LastAnswer>; 3] {
    ["first", "second", "third"].map(|id| journal.with_conn(|conn| read(conn, id)).unwrap())
}

fn kept(answer: &str) -> Option<LastAnswer> {
    Some(LastAnswer::Kept(answer.into()))
}

const NOT_KEPT: Option<LastAnswer> = Some(LastAnswer::NotKept);

fn limit(journal: &mut Journal, bytes: u64) {
    journal.with_tx(|tx| make_room(tx, bytes)).unwrap();
}

#[test]
fn each_incident_keeps_only_its_last_answer() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    write(&mut journal, &[saved("first", 1, 100, "one"), saved("second", 1, 100, "other")]);
    let one = journal.with_conn(charged_bytes).unwrap();
    write(&mut journal, &[saved("first", 3, 200, "three")]);
    write(&mut journal, &[saved("first", 2, 300, "an older revision that came late")]);
    assert_eq!(left(&journal), [kept("three"), kept("other"), None]);
    assert_eq!(journal.with_conn(charged_bytes).unwrap(), one + 2, "two letters more");
    write(&mut journal, &[saved("first", 3, 400, "again")]);
    assert_eq!(left(&journal)[0], kept("again"));
}

#[test]
fn only_the_answer_about_an_incident_that_is_over_gets_too_old() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    write(
        &mut journal,
        &[open("first", 1, "goes on"), saved("second", 1, 100, "over"), saved("third", 1, 101, "over")],
    );
    journal.with_tx(|tx| forget_ended_before(tx, 100)).unwrap();
    assert_eq!(left(&journal), [kept("goes on"), kept("over"), kept("over")], "as old as the limit");
    journal.with_tx(|tx| forget_ended_before(tx, 101)).unwrap();
    assert_eq!(left(&journal), [kept("goes on"), None, kept("over")]);
    // Its age counts from its end.
    write(&mut journal, &[SavedAnswer { is_open: false, ..saved("first", 2, 500, "ended") }]);
    journal.with_tx(|tx| forget_ended_before(tx, 500)).unwrap();
    assert_eq!(left(&journal), [kept("ended"), None, None]);
    journal.with_tx(|tx| forget_ended_before(tx, 501)).unwrap();
    assert_eq!(left(&journal), [None, None, None]);
}

/// The one that goes on is the oldest, and it is the last to go.
#[test]
fn answers_make_room_for_each_other_and_it_is_remembered_which_ones_went() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let text = "a".repeat(1_000);
    write(&mut journal, &[saved("second", 1, 200, &text), open("first", 100, &text), saved("third", 1, 300, &text)]);
    let bytes = journal.with_conn(charged_bytes).unwrap();
    limit(&mut journal, bytes);
    assert_eq!(left(&journal), [kept(&text), kept(&text), kept(&text)]);
    limit(&mut journal, bytes - 1);
    assert_eq!(left(&journal), [kept(&text), NOT_KEPT, kept(&text)]);
    assert_eq!(journal.with_conn(charged_bytes).unwrap(), bytes - 1_000, "as if it had said nothing");
    limit(&mut journal, bytes - 1_001);
    assert_eq!(left(&journal), [kept(&text), NOT_KEPT, NOT_KEPT]);
    limit(&mut journal, bytes - 2_001);
    assert_eq!(left(&journal), [NOT_KEPT, NOT_KEPT, NOT_KEPT]);
    // Nothing but the names is left, and there is no room for all of them.
    limit(&mut journal, bytes - 3_001);
    assert_eq!(left(&journal), [NOT_KEPT, None, NOT_KEPT]);
    write(&mut journal, &[saved("third", 2, 400, "new")]);
    assert_eq!(left(&journal)[2], kept("new"));
    limit(&mut journal, 0);
    assert_eq!((left(&journal), journal.with_conn(charged_bytes).unwrap()), ([None, None, None], 0));
}
