//! MySQL's poll sees that somebody waits. Who holds the row stands in a list that only the question reads.
use super::*;
use culprit_mysql_knowledge::{frozen_capture::FrozenCapture, reads::capture::recipes::DECLARED};
use culprit_mysql_provider::native_test_support::{RowHolder, acquire_row_lock_fixture};
use culprit_provider_roster::mysql::test_support::bind_mysql_frozen;

async fn told_of(held_by: RowHolder, sequence: u64) -> Told {
    let (polled, held) = acquire_row_lock_fixture(held_by).await.unwrap();
    let poll = of_the_database(CollectionSelection::plain_activity(), CollectionBudget::default());
    let polled = bind_mysql_frozen(FrozenCapture::Activity(polled), &poll).unwrap();
    let times =
        Times { polled: "2020-01-01T06:00:00.5Z", answered: "2020-01-01T06:00:10Z", recorded: "2020-01-01T12:01:00Z" };
    told(polled, times, sequence, async |focus| {
        let declared = DECLARED.iter().find(|read| read.id == "mysql.blocking").unwrap();
        let budget = declared.bounded(&CollectionBudget::default());
        let question = of_the_database(CollectionSelection::focused_blocking(focus), budget);
        bind_mysql_frozen(FrozenCapture::Blocking(held), &question).unwrap()
    })
    .await
}

#[tokio::test]
async fn the_answer_names_the_idle_session_that_changed_the_row() {
    let told = told_of(RowHolder::Asleep, 990_100).await;
    let incident = told.incident();
    assert_eq!(incident.case.status, DerivedAttributionStatus::ActorOnly, "{:#?}", incident.case.participants);
    assert_eq!(incident.only(Role::Affected).session_id().as_deref(), Some("1"));
    let [idle] = incident.others()[..] else { panic!("{:?}", incident.case.participants) };
    assert_eq!(idle.session_id().as_deref(), Some("2"));
    assert!(incident.blames_no_statement(), "its last statement is context, not what locked the row");
    let holder = told.captured.records().iter().find_map(|row| match &row.row().record {
        TelemetryRecord::Activity(actor) if actor.key.session.id == "2" => Some(actor),
        _ => None,
    });
    assert_eq!(holder.unwrap().key.transaction.as_deref(), Some("420"));
    assert!(!incident.claimed().is_empty());
    assert!(!incident.developer_action.is_empty() && !incident.verification.is_empty());
    let published = serde_json::to_string(&told.diagnosis).unwrap();
    assert!(!published.contains("private"), "a value of the application's statement");
}

#[tokio::test]
async fn the_wait_stays_a_case_if_nobody_holds_the_row_anymore() {
    let told = told_of(RowHolder::Gone, 990_200).await;
    let incident = told.incident();
    assert!(incident.others().is_empty(), "{:?}", incident.case.participants);
    assert_eq!(incident.only(Role::Affected).session_id().as_deref(), Some("1"));
    assert!(!incident.entry.reasons.is_empty());
}

#[tokio::test]
async fn the_answer_names_the_prepared_transaction_that_no_session_works_in() {
    let told = told_of(RowHolder::Prepared, 990_300).await;
    assert_eq!(told.incident().case.status, DerivedAttributionStatus::ActorOnly, "{:#?}", told.incident().case);
    let said = "It was prepared for a two-phase commit as 'order-7', so no session works in it. It keeps its locks until \
                somebody ends it. Find out from the application that prepared it how it was to end. Then run XA COMMIT \
                'order-7' or XA ROLLBACK 'order-7'.";
    blames_a_prepared_transaction(&told, "1", "trx 420", said);
    assert_eq!(told.basis.records().len(), 1, "the poll saw only the session that waits");
}
