//! The counters of a statement show that it waited for locks. Who had them, the polls of that time show.
use super::{super::of_waiting_statement, seen_running, who_held_it_up};
use crate::{
    blocking::made_up_engine::{receipt, request},
    case::{CaseExplanation, JudgedExplanation, Role, Status, who},
};
use culprit_check_kit::recorded_statement::{
    FoundQueries, RecordedName, RecordedPlan, RecordedStatements, SeenRunning, StatementIdentity,
};
use culprit_model::{
    NativePlanIdentity, NativeQueryIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
    workload::family::RecordedQuery,
};
use culprit_protocol::{
    blocking::SeenWait,
    derived_diagnosis::{
        DerivedCase,
        explanation::IncidentExplanation,
        participants::{DerivedParticipant, DerivedStatement, DerivedStatementIdentity, DerivedWhen},
    },
};

const OWN: &str = "0b";

/// It counts one statement for each hash and database.
struct Hashes;

impl RecordedStatements for Hashes {
    fn identify<'q>(&self, _: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
        None
    }

    fn counted_source(&self) -> Option<&'static culprit_protocol::CountedSource> {
        None
    }

    fn find(&self, seen: &SeenRunning<'_>, recorded: &[RecordedName<'_>], complete: bool) -> FoundQueries {
        assert!(!complete, "it counts others as well");
        let has_hash = |one: &RecordedName<'_>| Some(one.query.query_id.as_str()) == seen.query_hash;
        let is_here = |one: &RecordedName<'_>| one.query.qualifiers["schema"] == seen.database;
        match recorded.iter().position(has_hash) {
            Some(place) if is_here(&recorded[place]) => FoundQueries::Exact(place),
            Some(place) => FoundQueries::Family(vec![place]),
            None => FoundQueries::Unknown,
        }
    }

    fn plan_of<'p>(&self, _: &SeenRunning<'_>, _: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>> {
        None
    }
}

/// A poll in this minute saw a run of a statement with this hash wait for `blocker`.
fn seen(minute: u32, blocker: &str, hash: Option<&str>, database: &str) -> SeenWait {
    let mut waiter = request("60");
    (waiter.query_hash, waiter.database) = (hash.map(str::to_owned), Some(database.into()));
    seen_running(waiter, minute, blocker, Some(1_900), None)
}

/// The case, and how many sentences it has.
fn case_with(seen: &[SeenWait]) -> (DerivedCase, usize) {
    let counted =
        NativeQueryIdentity { query_id: OWN.into(), qualifiers: [("schema".to_owned(), "shop".to_owned())].into() };
    let statement = DerivedStatement {
        identity: Some(DerivedStatementIdentity::StatementCounters(counted.clone())),
        ..DerivedStatement::new(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected })
    };
    let when = DerivedWhen::look("2026-11-13T10:10:00Z");
    let mut said = IncidentExplanation::default();
    said.participants.add(DerivedParticipant::without_session(statement, when, None, receipt(&request("51")))).unwrap();
    let said = of_waiting_statement(said, &[&counted], &Hashes, who::SLOWER_STATEMENT, seen).unwrap();
    let mut case = CaseExplanation::default();
    case.add(said).unwrap();
    let JudgedExplanation { explanation, verdict } = case.judge(who::SLOWER_STATEMENT);
    (DerivedCase::new(verdict, Vec::new(), explanation.participants), explanation.claims.len())
}

#[test]
fn a_statement_that_waited_for_locks_gets_the_names_of_those_whom_the_polls_saw_with_them() {
    let (case, sentences) = case_with(&[seen(5, "71", Some(OWN), "shop"), seen(6, "72", Some(OWN), "shop")]);
    assert_eq!(who_held_it_up(&case), ["71", "72"]);
    assert_ne!(case.status, Status::Unestablished);
    assert_eq!(sentences, 1, "how often it was seen waiting");
    let itself = case.participants.entries.iter().filter(|entry| entry.actor.is_none() && entry.is(Role::Affected));
    assert_eq!(itself.count(), 1, "the case is still about the statement");
}

#[test]
fn a_wait_of_another_statement_or_in_another_database_names_nobody() {
    for other in [seen(5, "71", Some("0c"), "shop"), seen(5, "71", None, "shop"), seen(5, "71", Some(OWN), "archive")] {
        let (case, sentences) = case_with(&[other]);
        assert_eq!((case.status, sentences), (Status::Unestablished, 0));
        assert_eq!(who_held_it_up(&case), Vec::<&str>::new());
    }
}
