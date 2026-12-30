//! YugabyteDB leaves those who wait out of its lock view for a moment, twice a minute, and gives a waiting transaction another
//! name after the first one. The incident has to outlast both, and to end with the wait.
use super::*;
use culprit_protocol::{
    DiagnosticLifecycle::{self, Active, Resolved},
    text_query::{Row, scripted::Reader},
};
use culprit_provider_roster::yugabyte::test_support::bind_yugabyte_activity;
use culprit_yugabyte_knowledge::reads::{
    activity::{LastAnswer, capture},
    approval::Approval,
    recipes::Route,
};

const NODE: &str = "0123456789abcdef0123456789abcdef";
const HOLDER: &str = "271eb7d968894163b4f92f6cdc82cd89";
const WAITERS: [&str; 2] = ["42", "43"];

fn row(fields: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(fields.iter().map(|(name, value)| ((*name).into(), value.map(str::to_owned))))
}

/// One look, a minute after the one before.
struct Look {
    minute: u32,
    /// The last sign in the names of the transactions that wait. None if nobody does anything any more.
    waiting: Option<char>,
    /// Whether the view shows who waits, each time that it's asked.
    views: &'static [bool],
}

impl Look {
    fn at(&self, fraction: &str) -> String {
        format!("2020-01-01T06:{:02}:{fraction}Z", self.minute)
    }

    fn server(&self) -> Vec<Row> {
        vec![row(&[
            ("version", Some("PostgreSQL 15.12-YB-2026.1.2.0-b0")),
            ("compatibility", Some("150012")),
            ("database", Some("shop")),
            ("oid", Some("16384")),
            ("now", Some(&self.at("00.100000"))),
            ("started", Some("2019-12-31T00:00:00Z")),
            ("role_oid", Some("10")),
            ("all_stats", Some("t")),
            ("node", Some(NODE)),
            ("backend", Some("777")),
        ])]
    }

    /// The name that a session's transaction has.
    fn transaction(&self, pid: &str) -> Option<String> {
        Some(format!("6813ea23e45e4c5b80aa478b7b5a7{pid}{}", self.waiting?))
    }

    fn session(&self, pid: &str, transaction: &str, is_waiting: bool) -> Row {
        let at = self.at("00.100000");
        // The server begins the statement anew together with its transaction.
        let began = format!("2020-01-01T05:5{}:00.000002Z", self.waiting.filter(|_| is_waiting).unwrap_or('0'));
        row(&[
            ("observed_at", Some(&at)),
            ("pid", Some(pid)),
            ("backend_start", Some("2020-01-01T05:00:00.000001Z")),
            ("backend_type", Some("client backend")),
            ("query_start", Some(&began)),
            ("transaction_start", Some(&began)),
            ("transaction_id", Some(transaction)),
            ("database_oid", Some("16384")),
            ("database", Some("shop")),
            ("state", Some(if is_waiting { "active" } else { "idle in transaction" })),
            ("elapsed_ms", is_waiting.then_some("40000")),
            ("transaction_ms", Some("40000")),
            ("wait_event_type", is_waiting.then_some("RPCWait")),
            ("wait_event", is_waiting.then_some("StorageFlush")),
        ])
    }

    fn sessions(&self) -> Vec<Row> {
        let waiting = WAITERS.into_iter().filter_map(|pid| Some(self.session(pid, &self.transaction(pid)?, true)));
        std::iter::once(self.session("41", HOLDER, false)).chain(waiting).collect()
    }

    fn view(&self, second: usize, shows_them: bool) -> Vec<Row> {
        let at = self.at(["00.200000", "01.900000"][second]);
        let nobody = [("observed_at", Some(at.as_str())), ("settings", Some("3")), ("transactions", Some("3"))];
        if !shows_them {
            return vec![row(&nobody)];
        }
        let wait = |pid| {
            let waiter = self.transaction(pid).unwrap();
            let wait = [
                ("waiter", Some(waiter.as_str())),
                ("tablet", Some("a994aa242378432")),
                ("blocker", Some(HOLDER)),
                ("blocker_node", Some(NODE)),
                ("kind", Some("relation")),
                ("statements", Some("1")),
                ("longest_ms", Some("40000")),
                ("shortest_ms", Some("40000")),
                ("object", Some("shop.orders")),
            ];
            row(&[&nobody[..], &wait].concat())
        };
        WAITERS.map(wait).to_vec()
    }
}

/// The incidents about the wait after each look: which one it is, and how it stands. One that has ended is only in the
/// history from then on, and the look that ended it says so.
async fn incidents(looks: &[Look]) -> Vec<Vec<(String, DiagnosticLifecycle)>> {
    let (mut last, mut before) = (None::<LastAnswer>, None);
    let mut seen = vec![];
    for (look, sequence) in looks.iter().zip(1..) {
        let views = look.views.iter().enumerate().map(|(second, shows)| look.view(second, *shows));
        let replies = [look.server(), look.sessions(), look.server()].into_iter().chain(views).map(Ok).collect();
        let mut reader = Reader { replies, ..Default::default() };
        let budget = CollectionBudget::default().intersection(&Route::Activity.declared().limit);
        let request = of_the_database(CollectionSelection::plain_activity(), budget);
        let host = "fixture.invalid";
        let polled = capture(&mut reader, host, 5433, &request.budget, Approval::default()).await.unwrap();
        let at_once = |_| std::future::ready(());
        let (frame, answer) = polled.with_last_question(&mut reader, last.as_ref(), None, at_once).await.unwrap();
        assert!(reader.replies.is_empty(), "minute {}: the view wasn't asked again", look.minute);
        let poll = bind_yugabyte_activity(frame, &request).unwrap();
        let poll = retained(poll.description, poll.records, sequence).await;
        let update = followed(&poll, before.as_ref(), &look.at("02.000000"));
        let is_wait = |episode: &&DiagnosticEpisode| matches!(episode.signal, DiagnosticSignal::LockWait { .. });
        let changed = update.revisions.iter().map(|revision| &revision.episode);
        let ended = changed.filter(|episode| episode.lifecycle == Resolved);
        let waits = update.checkpoint.episodes.iter().chain(ended).filter(is_wait);
        seen.push(waits.map(|episode| (episode.id.clone(), episode.lifecycle)).collect());
        (last, before) = (Some(answer), Some(update.checkpoint));
    }
    seen
}

const FIRST: Look = Look { minute: 0, waiting: Some('1'), views: &[true] };

#[tokio::test]
async fn a_wait_that_the_server_shows_again_after_a_moment_and_by_another_name_is_one_incident() {
    let looks = [
        FIRST,
        Look { minute: 1, waiting: Some('2'), views: &[false, true] },
        Look { minute: 2, waiting: Some('3'), views: &[false, true] },
        Look { minute: 3, waiting: Some('3'), views: &[true] },
    ];
    let seen = incidents(&looks).await;
    let [(id, Active)] = &seen[0][..] else { panic!("{seen:?}") };
    assert_eq!(seen, vec![vec![(id.clone(), Active)]; looks.len()]);
}

#[tokio::test]
async fn an_incident_about_a_row_ends_with_the_wait() {
    for (next, why) in [
        (Look { minute: 1, waiting: None, views: &[false] }, "nobody runs anything"),
        (Look { minute: 1, waiting: Some('1'), views: &[false, false] }, "they wait for the storage"),
    ] {
        let seen = incidents(&[FIRST, next]).await;
        let [(id, Active)] = &seen[0][..] else { panic!("{seen:?}") };
        assert_eq!(seen[1], [(id.clone(), Resolved)], "{why}");
    }
}
