use super::*;
use crate::outbox::{
    fixture::{FixtureCaptures, journal},
    repository::CaptureJournal,
};

type Journal = CaptureJournal<FixtureCaptures>;

fn saved<'a>(episode_id: &'a str, revision: u64, saved_at: i64, answer: &'a str) -> SavedAnswer<'a> {
    SavedAnswer { episode_id, revision, saved_at, answer }
}

fn write(journal: &mut Journal, answers: &[SavedAnswer<'_>]) {
    journal.with_tx(|tx| answers.iter().try_for_each(|answer| save(tx, answer))).unwrap();
}

fn left(journal: &Journal) -> Vec<Option<String>> {
    ["first", "second", "third"].map(|id| journal.with_conn(|conn| read(conn, id)).unwrap()).into()
}

#[test]
fn each_incident_keeps_only_its_last_answer() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    write(&mut journal, &[saved("first", 1, 100, "one"), saved("second", 1, 100, "other")]);
    let one = journal.with_conn(charged_bytes).unwrap();
    write(&mut journal, &[saved("first", 3, 200, "three")]);
    write(&mut journal, &[saved("first", 2, 300, "an older revision that came late")]);
    assert_eq!(left(&journal), [Some("three".into()), Some("other".into()), None]);
    assert_eq!(journal.with_conn(charged_bytes).unwrap(), one + 2, "two letters more");
    write(&mut journal, &[saved("first", 3, 400, "again")]);
    assert_eq!(left(&journal)[0].as_deref(), Some("again"));
}

#[test]
fn old_answers_go_first_and_only_as_many_as_needed() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let text = "a".repeat(1_000);
    let all = [saved("second", 1, 200, &text), saved("first", 1, 100, &text), saved("third", 1, 300, &text)];
    write(&mut journal, &all);
    journal.with_tx(|tx| forget_before(tx, 100)).unwrap();
    let kept = |journal: &Journal| left(journal).iter().map(Option::is_some).collect::<Vec<_>>();
    assert_eq!(kept(&journal), [true, true, true], "as old as the limit");
    let bytes = journal.with_conn(charged_bytes).unwrap();
    journal.with_tx(|tx| keep_newest(tx, bytes)).unwrap();
    assert_eq!(kept(&journal), [true, true, true]);
    journal.with_tx(|tx| keep_newest(tx, bytes - 1)).unwrap();
    assert_eq!(kept(&journal), [false, true, true]);
    journal.with_tx(|tx| forget_before(tx, 201)).unwrap();
    assert_eq!(kept(&journal), [false, false, true]);
    journal.with_tx(|tx| keep_newest(tx, 0)).unwrap();
    assert_eq!((kept(&journal), journal.with_conn(charged_bytes).unwrap()), (vec![false; 3], 0));
}
