use super::*;
use crate::outbox::{
    fixture::{FixtureCaptures, journal},
    repository::CaptureJournal,
};
use culprit_protocol::{CollectionTarget, diagnostic_revision::RevisionEvidence};
use serde::Deserialize;

type Journal = CaptureJournal<FixtureCaptures>;

/// None of these targets has an incident.
#[derive(Deserialize)]
struct Episode;

impl CheckpointEpisode for Episode {
    const CONTROLLER_VERSION: u32 = 1;

    fn checkpoint_identity(&self) -> Option<(&str, &CollectionTarget)> {
        None
    }

    fn visit_checkpoint_originals<'a>(&'a self, _: &mut RevisionEvidence<'a>) -> Result<()> {
        Ok(())
    }
}

fn at(hour: u32) -> UtcInstant {
    UtcInstant::parse(&format!("2030-05-{:02}T{:02}:00:00Z", 6 + hour / 24, hour % 24)).unwrap()
}

fn part<'a>(server: &'a str, database: Option<&'a str>) -> WatchedPart<'a> {
    WatchedPart { server, database, controller_key: "none", read: "poll" }
}

fn answer(journal: &mut Journal, server: &str, database: Option<&str>, until: u32) {
    journal.with_tx(|tx| save_answer(tx, &part(server, database), &at(until))).unwrap();
}

/// Each target beside this one, with the hour until which it counts as one that answers.
fn beside(journal: &Journal, server: &str, database: Option<&str>) -> Vec<(Option<String>, Option<UtcInstant>)> {
    let others = journal.with_conn(|conn| other_parts::<Episode>(conn, &part(server, database))).unwrap();
    assert!(others.iter().all(|other| other.checkpoint.is_none()));
    others.into_iter().map(|other| (other.database, other.answers_until)).collect()
}

#[test]
fn a_database_finds_its_server_and_the_server_finds_its_databases() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    for (server, database) in [("one", None), ("one", Some("sales")), ("one", Some("stock")), ("two", Some("sales"))] {
        answer(&mut journal, server, database, 1);
    }
    let named = |name: &str, hour| (Some(name.to_owned()), Some(at(hour)));
    assert_eq!(beside(&journal, "one", None), [named("sales", 1), named("stock", 1)]);
    assert_eq!(beside(&journal, "one", Some("sales")), [(None, Some(at(1)))]);
    assert_eq!(beside(&journal, "two", None), [named("sales", 1)]);
    assert_eq!(beside(&journal, "two", Some("sales")), []);

    answer(&mut journal, "one", Some("sales"), 2);
    assert_eq!(beside(&journal, "one", None), [named("sales", 2), named("stock", 1)]);
}

#[test]
fn a_target_that_nobody_reads_any_more_is_forgotten_after_a_day() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    answer(&mut journal, "one", Some("sales"), 1);
    answer(&mut journal, "one", None, 26);
    assert_eq!(beside(&journal, "one", None).len(), 1);
    answer(&mut journal, "one", None, 27);
    assert_eq!(beside(&journal, "one", None), []);
}

/// Its polls fail, and one of its reports opened an incident. Whoever else sees the trouble has to find that.
#[test]
fn a_target_that_never_answered_is_found_and_costs_no_other_its_answer() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    journal.with_tx(|tx| save_part(tx, &part("one", None), &at(1))).unwrap();
    assert_eq!(beside(&journal, "one", Some("sales")), [(None, Some(at(1)))]);
    answer(&mut journal, "one", None, 5);
    journal.with_tx(|tx| save_part(tx, &part("one", None), &at(3))).unwrap();
    assert_eq!(beside(&journal, "one", Some("sales")), [(None, Some(at(5)))]);
}

/// The polls answer, and a report lacks its right. What only that report shows would be lost if the polls counted for it.
#[test]
fn a_target_answers_only_for_the_kind_of_read_that_answered() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    answer(&mut journal, "one", None, 1);
    let report = WatchedPart { read: "report", ..part("one", Some("sales")) };
    let others = journal.with_conn(|conn| other_parts::<Episode>(conn, &report)).unwrap();
    assert_eq!(others.iter().map(|other| &other.answers_until).collect::<Vec<_>>(), [&None]);
}
