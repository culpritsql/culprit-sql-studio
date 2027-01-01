//! Nobody has set up yet what the read of a server's log needs. That's no fault of the server and none of the collector.
use super::{at_the_wire::collected, *};

#[tokio::test(start_paused = true)]
async fn a_server_whose_log_nobody_has_set_up_yet_has_no_failed_read_and_no_incident() {
    let collected = collected(&POSTGRES, postgres::logged_failure_without_the_function()).await;
    assert_eq!(collected.problems, [""; 0], "every read ended as it should");
    let asked = collected.asked();
    assert!((2..=4).contains(&asked), "it waits longer each time, and it was asked {asked} times in 18 minutes");
    let pages = collected.pages().await;
    let found = answers(&pages).into_iter().filter(|answer| answer.kind == DerivedAnswerKind::Incident);
    assert_eq!(found.count(), 0, "{}", list(&pages));
}
