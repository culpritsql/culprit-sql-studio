//! Who has a row that others wait for, where the server's lists are easy to misread. Each case begins at a real server and
//! ends at what a person reads.

use super::super::super::product_read::{answers, list, only_incident, opened, printed, role, sql};
use super::super::native_support::watch::Watch;
use super::*;
use crate::checks_synthesis::case_reading::{Ran, TakingPart};
use culprit_core::WarehouseWindowReport;
use culprit_model::derived_diagnosis::{
    AnsweredStatementKind, DerivedAttributionStatus, DerivedParticipantRole as Role,
};
use culprit_protocol::derived_diagnosis::DerivedAnswerKind;

/// The collector finds the wait in its first poll and asks one question about it, before or after the wait is over.
async fn told(fixture: &mut BlockingFixture, is_over_first: bool) -> Vec<WarehouseWindowReport> {
    Box::pin(fixture.wait_until_blocked_for(TRIGGER_LIMIT)).await;
    let directory = owned::automatic_directory().unwrap();
    let cancellation = fixture.cancellation.clone();
    let configured = configured(&fixture.specification, &directory);
    let mut watch = Box::pin(Watch::start(&directory, configured, &cancellation)).await;
    let meanwhile = async {
        if is_over_first {
            Box::pin(fixture.release_and_complete()).await;
        }
    };
    let read = Box::pin(watch.read_everything(meanwhile)).await;
    let schedules = read.iter().map(String::as_str);
    assert_prompt_question(schedules.clone());
    assert_baselines(schedules, Completion::RowLock);
    if !is_over_first {
        Box::pin(fixture.release_and_complete()).await;
    }
    let pages = Box::pin(watch.told_about(CONNECTION)).await;
    eprintln!("{}\n\n{}", list(&pages), printed(&pages));
    pages
}

/// Whoever inserted the row is the one, in every case that there is. No session that waits is called responsible for the
/// others, and none is said to wait for itself.
fn blames_whoever_inserted_the_row(fixture: &BlockingFixture, pages: &[WarehouseWindowReport]) {
    let holder = fixture.holder_id.to_string();
    let (told, printed) = (answers(pages), printed(pages));
    let explained = format!("Session {holder} kept ");
    let is_explained = |headline: &Option<String>| headline.as_ref().is_some_and(|said| said.starts_with(&explained));
    assert_eq!(told.iter().filter(|answer| is_explained(&answer.headline)).count(), 1, "{printed}");
    for answer in told.iter().filter(|answer| answer.kind == DerivedAnswerKind::Incident) {
        let case = opened(pages, answer);
        let named: Vec<_> = case.with(Role::HeadBlocker).into_iter().map(Ran::session_id).collect();
        assert!(named.iter().all(|id| id.as_ref() == Some(&holder)), "{named:?}, not {holder}:\n{printed}");
        assert_eq!(answer.status == DerivedAttributionStatus::ActorOnly, !named.is_empty(), "{answer:#?}");
    }
    for waiting in fixture.waiter_ids() {
        assert!(!printed.contains(&format!("Session {waiting} kept")), "{waiting} only waited:\n{printed}");
    }
    assert!(printed.contains("INSERT INTO"), "what the session ran last:\n{printed}");
}

#[tokio::test]
#[ignore = "requires explicit nonce-owned MySQL8.4 or MariaDB11.8 supervisor and private safety receipt directory"]
async fn normal_builtin_mysql_row_owner_inserted_the_row_that_one_session_waits_for() {
    BlockingFixture::run(|fixture| {
        Box::pin(async move {
            Box::pin(fixture.prepare_inserted_row(1)).await;
            let pages = told(fixture, false).await;
            blames_whoever_inserted_the_row(fixture, &pages);
        })
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicit nonce-owned MySQL8.4 or MariaDB11.8 supervisor and private safety receipt directory"]
async fn normal_builtin_mysql_row_owner_inserted_the_row_that_three_sessions_wait_for() {
    BlockingFixture::run(|fixture| {
        Box::pin(async move {
            Box::pin(fixture.prepare_inserted_row(3)).await;
            let pages = told(fixture, false).await;
            blames_whoever_inserted_the_row(fixture, &pages);
        })
    })
    .await;
}

/// Nobody works in a prepared transaction whose client left. Another session has a transaction open as well, without a lock
/// on the row, and nobody says that it has one. Nor does anybody say that a session 0 exists.
async fn blames_the_prepared_transaction(fixture: &mut BlockingFixture, name: &str) {
    let pages = told(fixture, false).await;
    let (told, printed) = (answers(&pages), printed(&pages));
    let explained: Vec<_> = told
        .iter()
        .filter(|answer| answer.kind == DerivedAnswerKind::Incident)
        .map(|answer| (answer, opened(&pages, answer)))
        .filter(|(_, case)| !case.with(Role::HeadBlocker).is_empty())
        .collect();
    let [(answer, case)] = explained[..] else { panic!("one case with an owner:\n{printed}") };
    let owner = case.only(Role::HeadBlocker);
    assert_eq!(owner.session_id(), None, "no session works in it: {owner:#?}");
    assert_eq!(answer.status, DerivedAttributionStatus::ActorOnly, "{answer:#?}");
    let ends = format!("Then run XA COMMIT '{name}' or XA ROLLBACK '{name}'.");
    for said in ["It was prepared for a two-phase commit as ", "so no session works in it.", &ends] {
        assert!(printed.contains(said), "it doesn't say {said:?}:\n{printed}");
    }
    assert!(!printed.contains("Session 0"), "there is no such session:\n{printed}");
    for session in fixture.waiter_ids().into_iter().chain([fixture.holder_id]) {
        assert!(!printed.contains(&format!("Session {session} kept")), "{session} has no such lock:\n{printed}");
    }
}

#[tokio::test]
#[ignore = "requires explicit nonce-owned MySQL8.4 or MariaDB11.8 supervisor and private safety receipt directory"]
async fn normal_builtin_mysql_row_owner_is_a_prepared_transaction_that_changed_the_row() {
    BlockingFixture::run(|fixture| {
        Box::pin(async move {
            let name = Box::pin(fixture.prepare_left_transaction(owned::LeftRow::Changed)).await;
            blames_the_prepared_transaction(fixture, &name).await;
        })
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicit nonce-owned MySQL8.4 or MariaDB11.8 supervisor and private safety receipt directory"]
async fn normal_builtin_mysql_row_owner_is_a_prepared_transaction_that_inserted_the_row() {
    BlockingFixture::run(|fixture| {
        Box::pin(async move {
            let name = Box::pin(fixture.prepare_left_transaction(owned::LeftRow::Inserted)).await;
            blames_the_prepared_transaction(fixture, &name).await;
        })
    })
    .await;
}

/// The poll already saw who held the row. When the question runs too late to collect SQL, the original
/// session evidence must survive without turning either statement into the cause.
#[tokio::test]
#[ignore = "requires explicit nonce-owned MySQL8.4 or MariaDB11.8 supervisor and private safety receipt directory"]
async fn normal_builtin_mysql_row_owner_gave_the_row_back_before_the_question() {
    BlockingFixture::run(|fixture| {
        Box::pin(async move {
            Box::pin(fixture.prepare_row_lock()).await;
            let pages = told(fixture, true).await;
            let ((answer, case), printed) = (only_incident(&pages), printed(&pages));
            assert_eq!(role(answer), Some(AnsweredStatementKind::Suffered), "{answer:#?}");
            assert_eq!(answer.status, DerivedAttributionStatus::ActorOnly);
            assert_eq!(case.only(Role::HeadBlocker).session_id(), Some(fixture.holder_id.to_string()));
            assert!(case.blames_no_statement(), "{printed}");
            assert!(sql(answer).is_none() && printed.contains("SQL was not collected."), "{printed}");
            let holder = format!("Session {} kept 1 request waiting.", fixture.holder_id);
            assert!(answer.headline.as_ref().is_some_and(|headline| headline.starts_with(&holder)), "{printed}");
        })
    })
    .await;
}
