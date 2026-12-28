//! Everybody who waits for one row is one incident, which names who has it and what that session ran.
use super::*;
use culprit_protocol::{
    ActivityWaitOwner, MAX_BLOCKING_PARTICIPANTS, activity::PreviousRequest, collector_fleet::ActivityPolicy,
};
use std::{collections::BTreeSet, time::Duration};
use support::{Conn, Queryable};
use tokio::task::JoinSet;

#[path = "poll_cost.rs"]
mod poll_cost;
#[path = "table_queues.rs"]
mod table_queues;

/// The server is told to do without InnoDB's lists while more than 200 wait.
const TOO_MANY_FOR_THE_LIST: usize = 220;

/// So whoever has the row has to come first in the answer to a question.
const MORE_THAN_AN_ANSWER_NAMES: usize = MAX_BLOCKING_PARTICIPANTS as usize + 5;

/// Somebody who changed a row and does nothing more, and everybody who waits for that row.
struct Queue {
    holder: Conn,
    waiters: Vec<u32>,
    waiting: JoinSet<()>,
}

impl Queue {
    async fn behind_row(fixture: &OwnedServer, row: usize, waiters: usize) -> Self {
        let mut holder = fixture.control().await;
        holder.query_drop("USE culprit_smoke").await.unwrap();
        holder.query_drop("START TRANSACTION").await.unwrap();
        holder.query_drop(format!("UPDATE culprit_queues SET n=n+100 WHERE id={row}")).await.unwrap();
        let mut queue = Self { holder, waiters: Vec::new(), waiting: JoinSet::new() };
        for _ in 0..waiters {
            queue.add(fixture, format!("UPDATE culprit_queues SET n=n+1 WHERE id={row}")).await;
        }
        queue
    }

    async fn add(&mut self, fixture: &OwnedServer, statement: String) {
        self.wait(fixture.control().await, statement);
    }

    fn wait(&mut self, mut waiter: Conn, statement: String) {
        self.waiters.push(waiter.id());
        self.waiting.spawn(async move {
            waiter.query_drop("USE culprit_smoke").await.unwrap();
            waiter.query_drop("SET SESSION innodb_lock_wait_timeout=600").await.unwrap();
            // Some of them are killed.
            let _ = waiter.query_drop(statement).await;
            let _ = waiter.disconnect().await;
        });
    }

    async fn end(mut self) {
        self.holder.query_drop("ROLLBACK").await.unwrap();
        self.waiting.join_all().await;
        self.holder.disconnect().await.unwrap();
    }
}

/// Makes room for hundreds of sessions, and says how many the server let in before.
async fn let_connect(control: &mut Conn, sessions: u32) -> u32 {
    let before = control.query_first("SELECT @@GLOBAL.max_connections").await.unwrap().unwrap();
    control.query_drop(format!("SET GLOBAL max_connections={sessions}")).await.unwrap();
    before
}

/// The server ends a session a little after its client has left. The next test finds no place until then.
async fn put_the_limit_back(control: &mut Conn, limit: u32) {
    for _ in 0..600 {
        let open: Option<(String, u32)> =
            control.query_first("SHOW GLOBAL STATUS LIKE 'Threads_connected'").await.unwrap();
        if open.unwrap().1 < limit / 2 {
            return control.query_drop(format!("SET GLOBAL max_connections={limit}")).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the server still has the sessions of this test after a minute");
}

async fn make_the_table(control: &mut Conn) {
    for sql in [
        "USE culprit_smoke",
        "DROP TABLE IF EXISTS culprit_queues",
        "CREATE TABLE culprit_queues (id INT PRIMARY KEY, n INT NOT NULL) ENGINE=InnoDB",
        "INSERT INTO culprit_queues VALUES (1,0),(2,0),(3,0),(4,0)",
    ] {
        control.query_drop(sql).await.unwrap();
    }
}

fn poll() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: Default::default(),
    }
}

fn who_blocks_whom(focus: DiagnosticFocus) -> CollectionRequest {
    let DiagnosticFocus::Blocking { focus, .. } = focus else { panic!("who blocks whom") };
    CollectionRequest { selection: CollectionSelection::focused_blocking(*focus), ..poll() }
}

/// The same question about another session of the poll that the incident began in.
fn about(session: u32, polled: &Captured, focus: DiagnosticFocus) -> CollectionRequest {
    let DiagnosticFocus::Blocking { mut focus, .. } = focus else { panic!("who blocks whom") };
    let is_it = |row: &TelemetryRecord| matches!(row, TelemetryRecord::Activity(row) if row.key.session.id == session.to_string());
    let at = polled.records.iter().position(|record| is_it(&record.record)).unwrap();
    let TelemetryRecord::Activity(row) = &polled.records[at].record else { unreachable!() };
    focus.parent = polled.reference(at).unwrap();
    focus.statement_identity = row.statement_identity.clone();
    focus.original = row.as_ref().clone();
    CollectionRequest { selection: CollectionSelection::focused_blocking(*focus), ..poll() }
}

fn incidents(poll: &Captured, before: Option<&DiagnosticCheckpoint>) -> DiagnosticObservationUpdate {
    let references: Vec<_> = (0..poll.records.len()).map(|index| poll.reference(index).unwrap()).collect();
    let rows = poll.records.iter().zip(&references).map(|(record, reference)| {
        let TelemetryRecord::Activity(observation) = &record.record else { panic!("a session") };
        DiagnosticActivityRow { reference, observation }
    });
    let (source, rows) = (poll.source().unwrap(), rows.collect::<Vec<_>>());
    let at = &source.observation.activity().unwrap().at;
    observe_diagnostic_activity(source, &poll.capture_ref().unwrap(), &rows, before, &ActivityPolicy::default(), at)
        .unwrap()
}

/// Whoever presses "Live" sees everybody wait, and at the end of each chain the one who has the row. 220 of them are 24,310
/// pairs, more than an answer has room for.
async fn live_shows_who_has_the_row(fixture: &OwnedServer, lines: &[Queue], case: &str) {
    let provider = crate::mysql::real_server::provider(&fixture.specification).unwrap();
    let live = provider.live().await.unwrap();
    let listed = provider.lock_waits().await.unwrap().waits;
    let session = |id: &str| live.sessions.iter().find(|session| session.id == id);
    for line in lines {
        let holder = line.holder.id().to_string();
        for waiter in &line.waiters {
            let waiter = waiter.to_string();
            let mut ahead = vec![waiter.clone()];
            while let Some(blocker) = session(ahead.last().unwrap()).and_then(|session| session.blocked_by.clone()) {
                assert!(!ahead.contains(&blocker), "{case}: {ahead:?} and {blocker}");
                ahead.push(blocker);
            }
            assert_eq!(ahead.last(), Some(&holder), "{case}, live: {ahead:?}; {:?}", live.notes);
            assert_eq!(session(&waiter).unwrap().waiting_on_lock, Some(true), "{case}, live");
            assert!(listed.iter().any(|wait| wait.session == waiter), "{case}: the lock that {waiter} waits for");
        }
    }
}

/// The sessions for which the open incidents say that everybody waits.
fn blamed(checkpoint: &DiagnosticCheckpoint) -> BTreeSet<String> {
    let owner = |episode: &DiagnosticEpisode| {
        let DiagnosticSignal::LockWait { head, .. } = &episode.signal else { panic!("{:?}", episode.signal) };
        let later = || episode.queue.as_ref()?.head.as_ref();
        match head.as_ref().or_else(later).map(|head| &head.owner) {
            Some(ActivityWaitOwner::Session { id, .. }) => id.clone(),
            owner => panic!("nobody is named: {owner:?}"),
        }
    };
    checkpoint.episodes.iter().map(owner).collect()
}

/// The sessions that the server names in front of this one.
fn waits_for(capture: &Captured, session: &str) -> BTreeSet<String> {
    let rows = capture.records.iter().filter_map(|record| match &record.record {
        TelemetryRecord::Activity(row) if row.key.session.id == session => Some(row),
        _ => None,
    });
    let owners = rows.flat_map(|row| &row.wait).flat_map(|wait| &wait.owners);
    owners.filter_map(ActivityWaitOwner::session).map(|session| session.id).collect()
}

/// What this session ran last, as the answer to the incident's question says.
fn ran_last(answer: &Captured, session: &str) -> Option<String> {
    answer.records.iter().find_map(|record| {
        let TelemetryRecord::Activity(row) = &record.record else { return None };
        let Some(PreviousRequest::Statement { text }) = &row.previous else { return None };
        let culprit_model::plan::DefinitionPayload::Available { text, .. } = text else { return None };
        (row.key.session.id == session).then(|| text.clone())
    })
}

#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn everybody_who_waits_for_a_row_is_one_incident_that_names_who_has_it_and_its_statement() {
    let fixture = OwnedServer::open();
    let mut control = fixture.control().await;
    let limit = let_connect(&mut control, 400).await;
    make_the_table(&mut control).await;
    for (queues, waiters) in [(1, 50), (2, 25), (1, TOO_MANY_FOR_THE_LIST)] {
        let case = format!("{queues} queues of {waiters}");
        let mut captures = OwnedCaptures::new().unwrap();
        let mut lines = Vec::new();
        for row in 1..=queues {
            lines.push(Queue::behind_row(&fixture, row, waiters).await);
        }
        let holders: BTreeSet<_> = lines.iter().map(|line| line.holder.id().to_string()).collect();
        let (mut checkpoint, mut first): (Option<DiagnosticCheckpoint>, Option<BTreeSet<String>>) = (None, None);
        for sample in 1..=3 {
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            let polled = fixture.capture_request(&mut captures, "row-queues", poll()).await;
            let update = incidents(&polled, checkpoint.as_ref());
            assert_eq!(update.checkpoint.episodes.len(), queues, "{case}, poll {sample}");
            assert_eq!(blamed(&update.checkpoint), holders, "{case}, poll {sample}");
            let ids = update.checkpoint.episodes.iter().map(|episode| episode.id.clone()).collect();
            assert_eq!(*first.get_or_insert_with(|| BTreeSet::clone(&ids)), ids, "{case}, poll {sample}");
            if sample == 1 {
                assert_eq!(update.focuses.len(), queues, "{case}: one question for each");
                let mut answered = BTreeSet::new();
                for (_, focus) in update.focuses {
                    let answer = fixture.capture_request(&mut captures, "row-queues", who_blocks_whom(focus)).await;
                    answered.extend(holders.iter().filter_map(|holder| Some((holder, ran_last(&answer, holder)?))));
                }
                assert_eq!(answered.len(), queues, "{case}: what each of them ran, and not {answered:?}");
                assert!(answered.iter().all(|(_, sql)| sql.starts_with("UPDATE culprit_queues")), "{answered:?}");
            }
            checkpoint = Some(update.checkpoint);
        }
        live_shows_who_has_the_row(&fixture, &lines, &case).await;
        if waiters == TOO_MANY_FOR_THE_LIST {
            // Fewer wait now, so the server's list is asked again.
            for id in &lines[0].waiters[..waiters / 2] {
                control.query_drop(format!("KILL {id}")).await.unwrap();
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            let polled = fixture.capture_request(&mut captures, "row-queues", poll()).await;
            let update = incidents(&polled, checkpoint.as_ref());
            assert_eq!(blamed(&update.checkpoint), holders, "{case}, with the list again");
            let ids = update.checkpoint.episodes.iter().map(|episode| episode.id.clone()).collect::<BTreeSet<_>>();
            assert_eq!(Some(ids), first, "{case}: the same incident goes on");
        }
        for line in lines {
            line.end().await;
        }
    }
    control.query_drop("DROP TABLE culprit_queues").await.unwrap();
    put_the_limit_back(&mut control, limit).await;
    control.disconnect().await.unwrap();
}

/// The lock that the readers want goes together with the one that is held. They only stand behind the writer, who waits as
/// well. So a poll names the writer for them, and still all of them are one incident: that of the one who has the row.
#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn readers_behind_a_waiting_writer_belong_to_the_incident_of_whoever_has_the_row() {
    let fixture = OwnedServer::open();
    let mut control = fixture.control().await;
    make_the_table(&mut control).await;
    let read = "SELECT n FROM culprit_queues WHERE id=1 LOCK IN SHARE MODE";
    let mut holder = fixture.control().await;
    // MariaDB has no number for a transaction that has only read, so nobody could name it.
    let change = "UPDATE culprit_queues SET n=n+1 WHERE id=4";
    for sql in ["USE culprit_smoke", "START TRANSACTION", change, read] {
        holder.query_drop(sql).await.unwrap();
    }
    let mut line = Queue { holder, waiters: Vec::new(), waiting: JoinSet::new() };
    line.add(&fixture, "UPDATE culprit_queues SET n=n+1 WHERE id=1".into()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for _ in 0..6 {
        line.add(&fixture, read.into()).await;
    }
    let (writer, has_the_row) = (line.waiters[0].to_string(), BTreeSet::from([line.holder.id().to_string()]));
    let mut captures = OwnedCaptures::new().unwrap();
    let (mut checkpoint, mut asked): (Option<DiagnosticCheckpoint>, _) = (None, 0);
    for sample in 1..=3 {
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        let polled = fixture.capture_request(&mut captures, "readers", poll()).await;
        assert_eq!(waits_for(&polled, &writer), has_the_row, "poll {sample}: the writer");
        for reader in &line.waiters[1..] {
            let ahead = waits_for(&polled, &reader.to_string());
            assert_eq!(ahead, BTreeSet::from([writer.clone()]), "poll {sample}: a reader");
        }
        let update = incidents(&polled, checkpoint.as_ref());
        assert_eq!(update.checkpoint.episodes.len(), 1, "poll {sample}");
        assert_eq!(blamed(&update.checkpoint), has_the_row, "poll {sample}");
        for (_, focus) in update.focuses {
            let answer = fixture.capture_request(&mut captures, "readers", who_blocks_whom(focus)).await;
            assert_eq!(waits_for(&answer, &writer), has_the_row, "the writer is in the answer, and waits as well");
            asked += 1;
        }
        checkpoint = Some(update.checkpoint);
    }
    assert!(asked > 0, "an incident asks who is in the way");
    live_shows_who_has_the_row(&fixture, std::slice::from_ref(&line), "readers behind a writer").await;
    line.end().await;
    control.query_drop("DROP TABLE culprit_queues").await.unwrap();
    control.disconnect().await.unwrap();
}

/// Whoever has the row can wait too, for another one. InnoDB says of both that they wait, of this one and of everybody who
/// stands in line for the row. Here somebody in line has changed something before, so its transaction is the older one.
#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn whoever_has_a_row_and_waits_for_another_one_is_named_and_not_somebody_in_line() {
    let fixture = OwnedServer::open();
    let mut control = fixture.control().await;
    make_the_table(&mut control).await;
    let mut line = Queue::behind_row(&fixture, 1, 0).await;
    let (mut in_line, mut has_the_row) = (fixture.control().await, fixture.control().await);
    for (session, row) in [(&mut in_line, 3), (&mut has_the_row, 2)] {
        for sql in ["USE culprit_smoke", "START TRANSACTION"] {
            session.query_drop(sql).await.unwrap();
        }
        session.query_drop(format!("UPDATE culprit_queues SET n=n+1 WHERE id={row}")).await.unwrap();
    }
    let session = |id: u32| BTreeSet::from([id.to_string()]);
    let (head, blocker) = (session(line.holder.id()), session(has_the_row.id()));
    let change = |row| format!("UPDATE culprit_queues SET n=n+1 WHERE id={row}");
    line.wait(has_the_row, change(1));
    tokio::time::sleep(Duration::from_millis(500)).await;
    line.wait(in_line, change(2));
    tokio::time::sleep(Duration::from_millis(500)).await;
    for _ in 0..MORE_THAN_AN_ANSWER_NAMES {
        line.add(&fixture, change(2)).await;
    }
    let mut captures = OwnedCaptures::new().unwrap();
    let (mut checkpoint, mut asked): (Option<DiagnosticCheckpoint>, _) = (None, 0);
    for sample in 1..=2 {
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        let polled = fixture.capture_request(&mut captures, "a-chain", poll()).await;
        assert_eq!(waits_for(&polled, &line.waiters[0].to_string()), head, "poll {sample}");
        for waiter in &line.waiters[1..] {
            assert_eq!(waits_for(&polled, &waiter.to_string()), blocker, "poll {sample}");
        }
        let update = incidents(&polled, checkpoint.as_ref());
        assert_eq!(update.checkpoint.episodes.len(), 1, "poll {sample}");
        assert_eq!(blamed(&update.checkpoint), head, "poll {sample}");
        for (_, focus) in update.focuses {
            let last = *line.waiters.last().unwrap();
            let answer = fixture.capture_request(&mut captures, "a-chain", about(last, &polled, focus)).await;
            let ahead = waits_for(&answer, &last.to_string());
            assert!(ahead.is_superset(&blocker), "{ahead:?} without {blocker:?}, who has the row");
            asked += 1;
        }
        checkpoint = Some(update.checkpoint);
    }
    assert!(asked > 0, "an incident asks who is in the way");
    live_shows_who_has_the_row(&fixture, std::slice::from_ref(&line), "a chain").await;
    line.end().await;
    control.query_drop("DROP TABLE culprit_queues").await.unwrap();
    control.disconnect().await.unwrap();
}
