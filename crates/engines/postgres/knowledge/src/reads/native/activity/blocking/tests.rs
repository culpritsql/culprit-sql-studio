use super::*;
use crate::fixtures::blocking_rows::{Reader, activity_frame, metadata};
use culprit_model::derived_diagnosis::DerivedUnseen;
use culprit_protocol::text_query::ArrayParameter;

/// Answers for a server on which these sessions wait for these others. Nobody else waits.
#[derive(Default)]
struct Server {
    blocked_by: BTreeMap<u32, Vec<u32>>,
    /// The login may not see what these sessions do.
    hidden: BTreeSet<u32>,
    /// The process IDs that each question for the blockers was about.
    asked: Vec<Vec<u32>>,
    queries: usize,
}

#[async_trait::async_trait]
impl QueryRead for Server {
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        panic!("not a question of the walk: {sql}")
    }
    async fn query_array_rows(&mut self, sql: &str, targets: ArrayParameter, _: usize) -> Result<Vec<Row>> {
        self.queries += 1;
        let ArrayParameter::Text(targets) = targets else { panic!("the walk names its targets as text") };
        let targets: Vec<u32> = targets.chunks(3).map(|target| target[0].parse().unwrap()).collect();
        let field = |name: &str, value: String| (name.to_owned(), Some(value));
        if sql.contains(" AS owners FROM targets") {
            let edge = |pid: &u32| {
                Row::from_fields([
                    field("pid", pid.to_string()),
                    field("owners", serde_json::to_string(&self.blocked_by[pid]).unwrap()),
                ])
            };
            let rows = targets.iter().map(edge).collect();
            self.asked.push(targets);
            return Ok(rows);
        }
        let Some((_, owners)) = sql.split_once("owner_pid IN (") else { return Ok(vec![]) };
        let owners = owners.split_once(')').unwrap().0.split(',').map(|pid| pid.parse::<u32>().unwrap());
        Ok(owners
            .map(|owner| {
                let waiters: Vec<_> = targets.iter().filter(|pid| self.blocked_by[pid].contains(&owner)).collect();
                let row = match self.hidden.contains(&owner) {
                    true => hidden(owner),
                    false => metadata(owner, "42", self.blocked_by.contains_key(&owner)),
                };
                with(row, "blocking_waiters", serde_json::to_string(&waiters).unwrap())
            })
            .collect())
    }
}

fn with(row: Row, name: &str, value: String) -> Row {
    const FIELDS: [&str; 17] = [
        "observed_at",
        "pid",
        "backend_start",
        "backend_type",
        "query_start",
        "transaction_start",
        "database_oid",
        "database",
        "state",
        "wait_event_type",
        "wait_event",
        "elapsed_ms",
        "transaction_ms",
        "lock_wait_ms",
        "waited_lock",
        "username",
        "application_name",
    ];
    let known = FIELDS.iter().filter(|field| **field != name).map(|field| ((*field).to_owned(), row.text(field)));
    Row::from_fields(known.chain([(name.to_owned(), Some(value))]))
}

/// What PostgreSQL 18 answers about a session of another role if the login isn't a member of `pg_read_all_stats`.
fn hidden(pid: u32) -> Row {
    let shown = [
        ("observed_at", crate::fixtures::blocking_rows::AT),
        ("database_oid", "42"),
        ("database", "shop"),
        ("username", "payroll"),
        ("application_name", "nightly"),
    ];
    let shown = shown.map(|(name, value)| (name.to_owned(), Some(value.to_owned())));
    let unseen = ["backend_start", "backend_type", "query_start", "transaction_start", "state", "wait_event_type"];
    let unseen = unseen.map(|name| (name.to_owned(), None));
    Row::from_fields(shown.into_iter().chain([("pid".to_owned(), Some(pid.to_string()))]).chain(unseen))
}

fn wait(pid: u32, lock: &str, ms: u32) -> Row {
    with(with(metadata(pid, "42", true), "waited_lock", lock.into()), "lock_wait_ms", ms.to_string())
}

const OPTIONS: BlockingReadOptions<'_, str> =
    BlockingReadOptions { minimum_request_age_ms: 0, version: 180_000, database_oid: "42", max_snapshot_rows: 1_000 };

async fn walk(server: &mut Server, sessions: Vec<Row>) -> (BlockingWalk, ActivityFrame) {
    let mut frame = activity_frame(sessions);
    let walk = observe_blocking(server, &mut frame, OPTIONS).await.unwrap();
    (walk, frame)
}

fn facts_of(frame: &ActivityFrame, pid: u32) -> &crate::backend_activity::BackendPoint {
    let mut rows = frame.records.iter().filter_map(|record| record.facts.as_ref());
    rows.find(|row| row.key.session.id == pid.to_string()).unwrap()
}

/// A crowd that waits for one row. Its holder waits for a session that left its transaction open.
#[tokio::test]
async fn a_walk_from_a_crowd_reaches_the_end_of_the_chain_and_counts_whom_it_did_not_ask_about() {
    let blocked_by = (1..=100).map(|pid| (pid, vec![900])).chain([(900, vec![901])]).collect();
    let mut server = Server { blocked_by, ..Server::default() };
    // Session 50 has waited longest for the row. Session 7 is the only one that waits for another row.
    let session = |pid| match pid {
        50 => wait(pid, "row 1", 9_000),
        7 => wait(pid, "row 2", 10),
        _ => wait(pid, "row 1", 1_000 + pid),
    };
    let (walk, frame) = walk(&mut server, (1..=100).map(session).collect()).await;
    assert_eq!((walk.asked.len(), walk.not_asked), (64, 37));
    assert_eq!(walk.status, BlockingClosureStatus::LookupLimit);
    assert_eq!(server.asked.iter().map(Vec::len).collect::<Vec<_>>(), [32, 1, 31]);
    assert!(server.asked[0].contains(&50) && server.asked[0].contains(&7));
    assert_eq!(server.asked[1], [900]);
    assert_eq!(server.queries, 6, "two for each round");
    assert_eq!(facts_of(&frame, 900).wait.as_ref().unwrap().owners[0].session().unwrap().id, "901");
    let unanswered = (1..=100)
        .map(|pid| facts_of(&frame, pid))
        .filter(|row| row.wait.as_ref().unwrap().owners.is_empty())
        .inspect(|row| assert_eq!(row.blocking_status, ActivityBlockingStatus::Unknown));
    assert_eq!(unanswered.count(), 37);
}

#[tokio::test]
async fn up_to_half_of_the_places_are_one_question_and_every_place_is_used() {
    for (sessions, rounds, not_asked) in
        [(1, vec![1], 0), (32, vec![32], 0), (33, vec![32, 1], 0), (64, vec![32, 32], 0), (65, vec![32, 32], 1)]
    {
        let blocked_by = (1..=sessions).map(|pid| (pid, vec![900])).collect();
        let mut server = Server { blocked_by, ..Server::default() };
        let (walk, _) = walk(&mut server, (1..=sessions).map(|pid| wait(pid, "row 1", 1_000 + pid)).collect()).await;
        assert_eq!(server.asked.iter().map(Vec::len).collect::<Vec<_>>(), rounds);
        assert_eq!((walk.asked.len() + walk.not_asked, walk.not_asked), (sessions as usize, not_asked));
        assert_eq!(walk.status == BlockingClosureStatus::Observed, not_asked == 0, "{sessions} sessions");
    }
}

/// An `ALTER TABLE` waits for everybody who has read the table in an open transaction.
#[tokio::test]
async fn a_wait_for_more_sessions_than_fit_keeps_those_that_the_view_shows() {
    let observed = (BlockingClosureStatus::Observed, ActivityBlockingStatus::Known);
    let cut = (BlockingClosureStatus::LookupLimit, ActivityBlockingStatus::Unknown);
    for (readers, expected) in [(64, observed), (65, cut), (100, cut)] {
        let owners: Vec<u32> = (101..=100 + readers).collect();
        let last = 100 + readers;
        let mut server = Server { blocked_by: [(1, owners)].into(), ..Server::default() };
        let (walk, frame) = walk(&mut server, vec![wait(1, "table", 9_000), metadata(last, "42", false)]).await;
        let waiter = facts_of(&frame, 1);
        let named = waiter.wait.iter().flat_map(|wait| &wait.owners).filter_map(ActivityWaitOwner::session);
        let named: Vec<_> = named.map(|owner| owner.id.clone()).collect();
        assert_eq!(named.len(), 64);
        assert!(named.contains(&last.to_string()));
        assert_eq!(frame.records.len(), 65, "each of them is in the view");
        assert_eq!((walk.status, waiter.blocking_status), expected, "{readers} readers");
        assert_eq!((walk.asked.len(), walk.not_asked), (1, 0));
        assert_eq!(walk.left_out, readers as usize - 64);
    }
}

/// In a queue, everybody ahead is in the way of the last one. The server names them all, however few may have a row.
#[tokio::test]
async fn a_long_queue_counts_everybody_that_has_no_row() {
    let blocked_by = (1..=1_200).map(|pid| (pid, (pid + 1..=1_200).collect())).collect();
    let mut server = Server { blocked_by, ..Server::default() };
    let options = BlockingReadOptions { max_snapshot_rows: 65, ..OPTIONS };
    let mut frame = activity_frame(vec![wait(1, "row 1", 9_000)]);
    let walk = observe_blocking(&mut server, &mut frame, options).await.unwrap();
    assert_eq!(walk.status, BlockingClosureStatus::LookupLimit);
    assert_eq!((frame.records.len(), walk.left_out), (65, 1_200 - 65));
}

/// The server names whoever blocks also if the login may see nothing else of that session. So the answer names it too.
#[tokio::test]
async fn a_blocker_that_the_login_may_not_see_keeps_its_number() {
    let mut server = Server { blocked_by: [(1, vec![900])].into(), hidden: [900].into(), ..Server::default() };
    let (walk, frame) = walk(&mut server, vec![wait(1, "row 1", 9_000)]).await;
    assert_eq!((walk.status, walk.not_asked, walk.left_out), (BlockingClosureStatus::Observed, 0, 0));
    let waiter = facts_of(&frame, 1);
    assert_eq!(waiter.blocking_status, ActivityBlockingStatus::Known);
    let nobody_saw_when_it_began = ActivityWaitOwner::Session { id: "900".into(), generation: None };
    assert_eq!(waiter.wait.as_ref().unwrap().owners, std::slice::from_ref(&nobody_saw_when_it_began));
    assert_eq!(unresolved_owners(&frame), [nobody_saw_when_it_began]);
    let whose = DerivedUnseen::Withheld { user: Some("payroll".into()), application: Some("nightly".into()) };
    assert_eq!(waiter.session_context.unseen_owners, BTreeMap::from([("900".to_owned(), whose)]));
    assert_eq!(frame.records.len(), 1, "nothing is known of the other session, so it has no row");
}

/// A session can end while the server makes its list, and another one gets its number. Then the list can have both, and the
/// login may see only one of them.
#[tokio::test]
async fn a_blocker_that_is_listed_twice_is_the_one_that_the_login_may_see() {
    let seen = || metadata(900, "42", false);
    for listed in [[seen(), hidden(900)], [hidden(900), seen()]] {
        let mut server = Server { blocked_by: [(1, vec![900])].into(), ..Server::default() };
        let sessions = [wait(1, "row 1", 9_000)].into_iter().chain(listed).collect();
        let (walk, frame) = walk(&mut server, sessions).await;
        assert_eq!((walk.status, walk.left_out), (BlockingClosureStatus::Observed, 0));
        let blocker = facts_of(&frame, 900).key.session.clone();
        let it = ActivityWaitOwner::Session { id: blocker.id, generation: Some(blocker.generation) };
        assert_eq!(facts_of(&frame, 1).wait.as_ref().unwrap().owners, [it]);
        assert!(unresolved_owners(&frame).is_empty());
    }
}

#[tokio::test]
async fn an_answer_about_a_session_that_nobody_asked_for_ends_the_read() {
    let owners_of = |pids: &[u32]| {
        let field = |name: &str, value: String| (name.to_owned(), Some(value));
        let row = |pid: &u32| Row::from_fields([field("pid", pid.to_string()), field("owners", "[9]".into())]);
        decode_edges(pids.iter().map(row).collect(), &[1, 2].into(), &BTreeMap::new())
    };
    assert_eq!(owners_of(&[1, 2]).unwrap().len(), 2);
    assert!(owners_of(&[1, 3]).is_err());
    assert!(owners_of(&[1, 1]).is_err(), "two answers about one session");

    let edges = owners_of(&[1]).unwrap();
    let frame = activity_frame(vec![metadata(1, "42", true)]);
    let is_taken = async |waiters: &str| {
        let owner = with(metadata(9, "42", false), "blocking_waiters", waiters.into());
        let mut reader = Reader::new(vec![Ok(vec![owner])]);
        owner_context(&mut reader, &frame, &[], &edges, &[9].into(), &OPTIONS).await.is_ok()
    };
    assert!(is_taken("[1]").await);
    assert!(!is_taken("[1,2]").await, "the first answer didn't name session 2");
    assert!(!is_taken("[]").await);
}

#[tokio::test]
async fn the_locks_of_a_chain_are_only_asked_for_if_somebody_waits_and_the_server_has_them() {
    let mut frame = activity_frame(vec![metadata(1, "42", true)]);
    for (version, asked) in [(180_000, BTreeSet::new()), (130_000, BTreeSet::from([0]))] {
        let mut server = Server { blocked_by: BTreeMap::new(), ..Server::default() };
        assert!(!relation_locks::read(&mut server, &mut frame, version, &asked).await.unwrap());
        name_locks(&mut server, &mut frame, version, &asked).await.unwrap();
        assert_eq!(server.queries, 0, "{version}");
    }
    let mut server = Server { blocked_by: BTreeMap::new(), ..Server::default() };
    name_locks(&mut server, &mut frame, MIN_LOCK_VERSION, &BTreeSet::from([0])).await.unwrap();
    assert_eq!(server.queries, 1);
}
