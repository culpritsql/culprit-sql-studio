//! One session waits for a row that another one has, up to what a person reads of it: also if the wait was over before the
//! collector could ask about it, and if its login may not see who has the row.

use super::super::super::product_read::{list, only_incident, printed, role, sql};
use super::super::native_support::watch::Watch;
use super::*;
use crate::checks_synthesis::case_reading::{Ran, TakingPart};
use culprit_core::WarehouseWindowReport;
use culprit_model::derived_diagnosis::{AnsweredStatementKind, DerivedParticipantRole as Role};
use culprit_postgres_provider::native_test_support::{RowWaitFixture, Watcher};

/// The collector polls, then the wait goes on or is over, and then the collector asks.
async fn told(fixture: &mut RowWaitFixture, case: &str, is_over_first: bool) -> Vec<WarehouseWindowReport> {
    fixture.wait_for_the_row(Duration::from_millis(WaitLimit::WAIT.lasts_ms)).await;
    let directory = owned::automatic_directory(case).unwrap();
    let cancellation = fixture.cancellation.clone();
    let configured = configured_spec(&fixture.specification, "CULPRIT_PREVIEW_PG_PASSWORD", &directory);
    let mut watch = Box::pin(Watch::start(&directory, configured, &cancellation)).await;
    if fixture.hidden_login().is_some() {
        // Each of them tells about the sessions or the statements of all logins.
        for read in ["postgres.statement-counters", "postgres.replication", "postgres.cleanup"] {
            watch.may_not_read(read);
        }
    }
    let meanwhile = async {
        if is_over_first {
            Box::pin(fixture.release()).await;
        }
    };
    let read = Box::pin(watch.read_everything(meanwhile)).await;
    assert_eq!(read[..2], ["postgres.activity", "postgres.blocking"], "{read:?}");
    let pages = Box::pin(watch.told_about(NATIVE_CONNECTION)).await;
    eprintln!("{}\n\n{}", list(&pages), printed(&pages));
    pages
}

/// Its poll saw who had the row. That stays true, although nobody has it any more when the collector asks.
#[tokio::test]
#[ignore = "requires the nonce-owned PostgreSQL18 fixture and explicit private safety receipt directory"]
async fn normal_builtin_pg_row_wait_that_ended_before_the_question_still_names_who_had_the_row() {
    RowWaitFixture::run(Watcher::Everybody, |fixture| {
        Box::pin(async move {
            fixture.hold_idle().await;
            let pages = told(fixture, "row-wait-ended", true).await;
            let ((answer, case), printed) = (only_incident(&pages), printed(&pages));
            let head = case.only(Role::HeadBlocker).session_id();
            assert_eq!(head.as_deref(), Some(fixture.holder()), "{printed}");
            let headline = answer.headline.as_deref().unwrap();
            assert!(
                headline.starts_with(&format!("Session {} kept 1 request waiting. ", fixture.holder())),
                "{headline}"
            );
        })
    })
    .await;
}

/// The server tells this login whose session has the row and not what it does. So the case names the session with its
/// login, and says which right is missing. It doesn't take the session for one that does nothing.
#[tokio::test]
#[ignore = "requires the nonce-owned PostgreSQL18 fixture and explicit private safety receipt directory"]
async fn normal_builtin_pg_row_wait_names_a_holder_that_the_login_may_not_see() {
    RowWaitFixture::run(Watcher::OnlyWhoWaits, |fixture| {
        Box::pin(async move {
            fixture.hold_idle().await;
            let pages = told(fixture, "row-wait-hidden-holder", false).await;
            let ((_, case), printed) = (only_incident(&pages), printed(&pages));
            // The PID is visible in both samples, but this login cannot verify the session's
            // generation or whether the holder was itself waiting on somebody else.
            assert!(case.with(Role::HeadBlocker).is_empty(), "{printed}");
            let holders = case.with(Role::LastKnownBlocker);
            assert!(!holders.is_empty(), "{printed}");
            for holder in holders {
                assert_eq!(holder.session_id().as_deref(), Some(fixture.holder()), "{printed}");
                assert!(holder.statements.iter().all(|known| !known.statement().sql.is_available()), "{holder:#?}");
            }
            assert!(!printed.contains("idle"), "nobody read what it does:\n{printed}");
            let login = format!("login {}, but the collector's login may not see", fixture.hidden_login().unwrap());
            for said in [login.as_str(), "a role with pg_read_all_stats"] {
                assert!(printed.contains(said), "it doesn't say {said:?}:\n{printed}");
            }
        })
    })
    .await;
}

/// Its transaction began with the statement that still runs, so nothing else can have taken the lock. The answer names it.
#[tokio::test]
#[ignore = "requires the nonce-owned PostgreSQL18 fixture and explicit private safety receipt directory"]
async fn normal_builtin_pg_row_wait_names_the_statement_that_took_the_lock_and_still_runs() {
    RowWaitFixture::run(Watcher::Everybody, |fixture| {
        Box::pin(async move {
            fixture.hold_while_running().await;
            let pages = told(fixture, "row-wait-running-holder", false).await;
            let ((answer, case), printed) = (only_incident(&pages), printed(&pages));
            let head = case.only(Role::HeadBlocker);
            assert_eq!(head.session_id().as_deref(), Some(fixture.holder()), "{printed}");
            assert!(head.is_responsible() || head.is_supported(), "{head:#?}");
            assert_eq!(role(answer), Some(AnsweredStatementKind::Responsible), "{answer:#?}");
            assert!(sql(answer).unwrap().starts_with("WITH changed AS (UPDATE "), "{answer:#?}");
        })
    })
    .await;
}
