//! A report of SQL Server shows a trouble, and the collector asks more about it. This server hides when it was started. So
//! nobody knows whether it was started again since that report, unless a session shows it that was there before.
use super::shown_by_a_report::{TASK_SPACE, a_transaction_stays_open, where_the_start_is_hidden};
use super::*;
use chrono::TimeDelta;

/// Only an answer that counts is kept.
const ANSWER: &str = "the 1 captured task row remains in the retained result";
/// Names the right that would show it.
const WITHOUT_IT: &str = "but the login lacks ##MS_ServerStateReader##, so nobody knows whether the server was restarted \
                          after the trouble was last seen";

/// How the collector is connected, and what the server does. Both get the moment between the first report with the trouble
/// and its question.
struct Runs {
    tier: &'static str,
    /// So many reports show the trouble.
    reports: u32,
    connected: fn(DateTime<Utc>) -> Vec<DateTime<Utc>>,
    restarts: fn(DateTime<Utc>) -> Option<DateTime<Utc>>,
}

impl Runs {
    /// How often somebody asked, and everything that a person reads.
    async fn told(self) -> (usize, String) {
        // The report comes 20 seconds after the trouble has begun, and the collector asks 2 seconds later. Both move by a
        // second when the schedule gets another read.
        let mut reported = where_the_start_is_hidden(a_transaction_stays_open());
        let each = reported.each();
        let between = clock::now() + each + TimeDelta::milliseconds(20_500);
        let runs_on = reported.server.runs_on.as_mut().unwrap();
        runs_on.tier = self.tier;
        runs_on.connected = (self.connected)(between);
        runs_on.restarts = (self.restarts)(between);
        reported.lasts = self.reports;
        let (collector, _) = reported.collected().await;

        let investigated = collector.servers.lock().unwrap()[SHOP].investigated.clone();
        let read = investigated.iter().filter(|(recipe, _)| *recipe == TASK_SPACE);
        let read: BTreeSet<_> = read.map(|(_, at)| (*at - between).num_milliseconds()).collect();
        // The schedule sends the same read every five minutes. A question comes seconds after a report.
        let follows_a_report = |ms: &&i64| (1..2_000).contains(&ms.rem_euclid(each.as_millis() as i64));
        let asked: Vec<_> = read.iter().filter(follows_a_report).copied().collect();
        assert!(asked.first().is_some_and(|ms| (1..2_000).contains(ms)), "read {read:?} ms after that moment");
        (asked.len(), printed(&collector.told_about(SHOP, 5).await))
    }
}

/// The new connection could lead to a server that was started again.
#[tokio::test(start_paused = true)]
async fn an_answer_over_a_new_connection_does_not_count_for_the_report_before_it() {
    let runs = Runs { tier: "GeneralPurpose", reports: 1, connected: |_| vec![], restarts: |_| None };
    let (asked, told) = runs.told().await;
    assert_eq!(asked, 1);
    assert!(!told.contains(ANSWER) && told.contains(WITHOUT_IT), "{told}");
}

/// The next report still shows the trouble, and it's younger than the connection.
#[tokio::test(start_paused = true)]
async fn an_answer_over_that_connection_counts_for_the_next_report() {
    let connected = |between| vec![between - a_transaction_stays_open().each(), between];
    let runs = Runs { tier: "GeneralPurpose", reports: 2, connected, restarts: |_| None };
    let (asked, told) = runs.told().await;
    assert_eq!(asked, 2);
    assert!(told.contains(ANSWER), "{told}");
}

/// Hyperscale names its servers, so the login of anybody there says as much as our own.
#[tokio::test(start_paused = true)]
async fn an_answer_counts_if_somebody_else_has_been_logged_in_since_before_the_report() {
    let runs = Runs { tier: "Hyperscale", reports: 1, connected: |_| vec![], restarts: |_| None };
    let (asked, told) = runs.told().await;
    assert_eq!(asked, 1);
    assert!(told.contains(ANSWER) && !told.contains(WITHOUT_IT), "{told}");
}

/// The number of the session can belong to somebody else there by now.
#[tokio::test(start_paused = true)]
async fn an_answer_after_a_restart_never_counts_for_the_report_before_it() {
    let runs = Runs { tier: "Hyperscale", reports: 1, connected: |_| vec![], restarts: Some };
    let (asked, told) = runs.told().await;
    assert_eq!(asked, 1);
    assert!(!told.contains(ANSWER) && told.contains(WITHOUT_IT), "{told}");
}

/// Each read there opens a connection of its own, so no answer ever counts. The server pays for three of them, however long
/// the trouble lasts, and the page says that nobody asks any more.
#[tokio::test(start_paused = true)]
async fn a_server_that_never_shows_its_run_is_asked_only_three_times() {
    let runs = Runs { tier: "GeneralPurpose", reports: 5, connected: |_| vec![], restarts: |_| None };
    let (asked, told) = runs.told().await;
    assert_eq!(asked, 3);
    let answered = format!("The server answered 3 times, {WITHOUT_IT}");
    assert!(!told.contains(ANSWER) && told.contains(&answered), "{told}");
    assert!(told.contains("Culprit doesn't ask this question again in this incident."), "{told}");
}
