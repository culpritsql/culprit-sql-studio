//! Everybody who waits for one row is one incident, which names who has it and what that session ran.
use super::*;
use culprit_protocol::{ActivityWaitOwner, activity::PreviousRequest, collector_fleet::ActivityPolicy};
use std::{collections::BTreeSet, time::Duration};
use support::{Conn, Queryable};
use tokio::task::JoinSet;

/// The server is told to do without InnoDB's lists while more than 200 wait.
const TOO_MANY_FOR_THE_LIST: usize = 220;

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
            let mut waiter = fixture.control().await;
            queue.waiters.push(waiter.id());
            queue.waiting.spawn(async move {
                waiter.query_drop("USE culprit_smoke").await.unwrap();
                waiter.query_drop("SET SESSION innodb_lock_wait_timeout=600").await.unwrap();
                // Some of them are killed.
                let _ = waiter.query_drop(format!("UPDATE culprit_queues SET n=n+1 WHERE id={row}")).await;
                let _ = waiter.disconnect().await;
            });
        }
        queue
    }

    async fn end(mut self) {
        self.holder.query_drop("ROLLBACK").await.unwrap();
        self.waiting.join_all().await;
        self.holder.disconnect().await.unwrap();
    }
}

fn poll() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: Default::default(),
    }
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
    let limit: u32 = control.query_first("SELECT @@GLOBAL.max_connections").await.unwrap().unwrap();
    for sql in [
        "SET GLOBAL max_connections=400",
        "USE culprit_smoke",
        "DROP TABLE IF EXISTS culprit_queues",
        "CREATE TABLE culprit_queues (id INT PRIMARY KEY, n INT NOT NULL) ENGINE=InnoDB",
        "INSERT INTO culprit_queues VALUES (1,0),(2,0),(3,0),(4,0)",
    ] {
        control.query_drop(sql).await.unwrap();
    }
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
                    let DiagnosticFocus::Blocking { focus, .. } = focus else { panic!("who blocks whom") };
                    let mut question = poll();
                    question.selection = CollectionSelection::focused_blocking(*focus);
                    let answer = fixture.capture_request(&mut captures, "row-queues", question).await;
                    answered.extend(holders.iter().filter_map(|holder| Some((holder, ran_last(&answer, holder)?))));
                }
                assert_eq!(answered.len(), queues, "{case}: what each of them ran, and not {answered:?}");
                assert!(answered.iter().all(|(_, sql)| sql.starts_with("UPDATE culprit_queues")), "{answered:?}");
            }
            checkpoint = Some(update.checkpoint);
        }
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
    control.query_drop(format!("SET GLOBAL max_connections={limit}")).await.unwrap();
    control.disconnect().await.unwrap();
}
