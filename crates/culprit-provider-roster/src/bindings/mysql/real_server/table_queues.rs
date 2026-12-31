//! A change of a table waits for a transaction that somebody forgot, and everybody who comes later waits for the change. That
//! is one incident, which names both.
use super::*;
use culprit_model::coverage::UnreadAnswer;
use culprit_mysql_knowledge::lock_capture::{METADATA_INSTRUMENT_SQL, metadata_locks_not_listed};
use std::time::Instant;

const INSTRUMENT: &str =
    "UPDATE performance_schema.setup_instruments SET ENABLED='{}', TIMED='{}' WHERE NAME='wait/lock/metadata/sql/mdl'";

/// What the process list says of somebody who waits for a table, and of somebody who reads one.
pub(super) const WAITS: &str = "STATE='Waiting for table metadata lock'";
const READS: &str = "STATE IN ('executing','Sending data')";

/// The server says in whole seconds how long somebody has waited for a table, so this takes a second longer.
pub(super) const WORTH_AN_INCIDENT: Duration = super::WORTH_AN_INCIDENT.saturating_add(Duration::from_secs(1));

/// What the answer to the incident's question says that this session runs, or ran last.
fn statement_of(answer: &Captured, session: &str) -> Option<String> {
    let runs = answer.records.iter().find_map(|record| match &record.record {
        TelemetryRecord::Activity(row) if row.key.session.id == session => match &row.statement {
            culprit_model::plan::DefinitionPayload::Available { text, .. } => Some(text.clone()),
            culprit_model::plan::DefinitionPayload::Unavailable { .. } => None,
        },
        _ => None,
    });
    runs.or_else(|| ran_last(answer, session))
}

/// A poll that found all of these waiting for a table, and how long it took. MariaDB wakes each of them once a second, to
/// see whether its client is still there. A poll that comes just then is right not to call that session blocked, so another
/// one is taken.
pub(super) async fn poll_while_all_wait(
    fixture: &OwnedServer,
    captures: &mut OwnedCaptures,
    label: &str,
    sessions: &[u32],
) -> (Box<Captured>, Duration) {
    for _ in 0..5 {
        let began = Instant::now();
        let polled = fixture.capture_request(captures, label, poll()).await;
        let took = began.elapsed();
        let waiting: BTreeSet<_> =
            polled.records.iter().filter_map(|record| waits_for_a_table(&record.record)).collect();
        let awake: Vec<_> = sessions.iter().filter(|session| !waiting.contains(&session.to_string())).collect();
        if awake.is_empty() {
            return (polled, took);
        }
        println!("{label}: a poll found {awake:?} awake");
        tokio::time::sleep(NEXT_POLL).await;
    }
    panic!("{label}: five polls in a row found somebody awake");
}

/// The session, if the server says that it waits for a table.
fn waits_for_a_table(record: &TelemetryRecord) -> Option<String> {
    let TelemetryRecord::Activity(row) = record else { return None };
    let state = row.wait.as_ref()?.native_type.as_ref()?;
    (WAITS == format!("STATE='{state}'")).then(|| row.key.session.id.clone())
}

/// Turns the server's list of such locks on or off, and says what it was before.
pub(super) async fn list_table_locks(control: &mut Conn, enabled: &str) -> String {
    let before: String = control.query_first(METADATA_INSTRUMENT_SQL).await.unwrap().unwrap();
    control.query_drop(INSTRUMENT.replace("{}", enabled)).await.unwrap();
    before
}

/// The statement of whoever forgot the transaction. It names the database, so it works from any other one too.
const ONLY_READS: &str = "SELECT COUNT(*) FROM culprit_smoke.culprit_queues";

/// Why the change has to wait.
#[derive(Clone, Copy, Debug)]
enum InTheWay {
    /// Somebody read the table in a transaction, and does nothing since then.
    ForgottenTransaction,
    /// One statement reads the table for minutes.
    LongSelect,
}

impl InTheWay {
    /// What that session ran, or runs.
    fn statement(self) -> &'static str {
        match self {
            Self::ForgottenTransaction => ONLY_READS,
            // It works all the time. It's killed at the end. MySQL 9.7 has no `MD5()` by itself.
            Self::LongSelect => "SELECT SUM(BENCHMARK(1000000000, SHA2(n, 256))) FROM culprit_queues",
        }
    }
}

impl Queue {
    /// Everybody behind a change, and who is responsible for it.
    async fn behind(in_the_way: InTheWay, works_in: WorksIn, fixture: &OwnedServer, readers: usize) -> (Self, u32) {
        match in_the_way {
            InTheWay::ForgottenTransaction => {
                let line = Self::behind_a_change(fixture, works_in, readers).await;
                let holder = line.holder.id();
                (line, holder)
            }
            InTheWay::LongSelect => {
                let mut line = Self { holder: fixture.control().await, waiters: Vec::new(), waiting: JoinSet::new() };
                line.add(fixture, in_the_way.statement().into()).await;
                line.until_everybody(READS, fixture).await;
                let reads = line.waiters.remove(0);
                line.change_the_table(fixture, readers).await;
                (line, reads)
            }
        }
    }

    /// Whoever forgot the transaction only read. The change is the first one that waits.
    pub(super) async fn behind_a_change(fixture: &OwnedServer, works_in: WorksIn, readers: usize) -> Self {
        let mut holder = works_in.open(fixture).await;
        for sql in ["START TRANSACTION", ONLY_READS] {
            holder.query_drop(sql).await.unwrap();
        }
        let mut line = Self { holder, waiters: Vec::new(), waiting: JoinSet::new() };
        line.change_the_table(fixture, readers).await;
        line
    }

    async fn change_the_table(&mut self, fixture: &OwnedServer, readers: usize) {
        self.add(fixture, "ALTER TABLE culprit_queues ADD COLUMN late INT NULL".into()).await;
        // Whoever reads before the change waits doesn't wait at all.
        self.until_everybody(WAITS, fixture).await;
        self.add_readers(fixture, readers).await;
    }

    async fn add_readers(&mut self, fixture: &OwnedServer, readers: usize) {
        self.add_many(fixture, readers, "SELECT SUM(n) FROM culprit_queues").await;
        self.until_everybody(WAITS, fixture).await;
    }

    /// The change comes last. As soon as it's gone, the others don't wait any more.
    async fn kill_the_waiters(&mut self, control: &mut Conn) {
        let last_first: Vec<_> = self.waiters.drain(..).rev().collect();
        kill(control, &last_first).await;
    }
}

#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn everybody_behind_a_change_of_a_table_is_one_incident_that_names_who_forgot_a_transaction() {
    let fixture = OwnedServer::open();
    let mut control = fixture.control().await;
    let limit = let_connect(&mut control, 400).await;
    let list = list_table_locks(&mut control, "YES").await;
    for (in_the_way, works_in, readers) in [
        (InTheWay::ForgottenTransaction, WorksIn::None, 3),
        (InTheWay::ForgottenTransaction, WorksIn::Another, 200),
        (InTheWay::LongSelect, WorksIn::TheSame, 200),
    ] {
        make_the_table(&mut control).await;
        let (line, responsible) = Queue::behind(in_the_way, works_in, &fixture, readers).await;
        let (holder, change) = (BTreeSet::from([responsible.to_string()]), line.waiters[0].to_string());
        let mut captures = OwnedCaptures::new().unwrap();
        let (mut checkpoint, mut first): (Option<DiagnosticCheckpoint>, Option<String>) = (None, None);
        let mut ran = BTreeSet::new();
        for sample in 1..=3 {
            tokio::time::sleep(if sample == 1 { WORTH_AN_INCIDENT } else { NEXT_POLL }).await;
            let case = format!("{in_the_way:?} in {works_in:?}, {readers} readers, poll {sample}");
            let (polled, _) = poll_while_all_wait(&fixture, &mut captures, "table-queues", &line.waiters).await;
            assert_eq!(waits_for(&polled, &change), holder, "{case}: the change");
            for reader in &line.waiters[1..] {
                let ahead = waits_for(&polled, &reader.to_string());
                assert_eq!(ahead, BTreeSet::from([change.clone()]), "{case}: a reader");
            }
            let update = incidents(&polled, checkpoint.as_ref());
            assert_eq!(update.checkpoint.episodes.len(), 1, "{case}");
            assert_eq!(blamed(&update.checkpoint), holder, "{case}");
            let id = update.checkpoint.episodes[0].id.clone();
            assert_eq!(*first.get_or_insert_with(|| id.clone()), id, "{case}");
            for (_, focus) in update.focuses {
                let answer = fixture.capture_request(&mut captures, "table-queues", who_blocks_whom(focus)).await;
                assert_eq!(waits_for(&answer, &change), holder, "{case}: the change is in the answer");
                let (login, host) =
                    client_of(&answer, &responsible.to_string()).expect("the answer has whoever is in the way");
                assert!(login == login_of(&fixture) && !host.is_empty(), "{case}: {login} from {host}");
                ran.extend(holder.iter().filter_map(|holder| statement_of(&answer, holder)));
            }
            checkpoint = Some(update.checkpoint);
        }
        // The numbers in a statement can be somebody's values, so they aren't shown.
        let [shown] = Vec::from_iter(&ran)[..] else { panic!("{in_the_way:?}, {readers} readers: {ran:?}") };
        let plain = |sql: &str| sql.replace([' ', '`'], "");
        let read = plain(in_the_way.statement().split("1000000000").next().unwrap());
        assert!(plain(shown).starts_with(&read), "{in_the_way:?}: {shown}");
        if matches!(in_the_way, InTheWay::LongSelect) {
            control.query_drop(format!("KILL {responsible}")).await.unwrap();
        }
        line.end().await;
    }
    control.query_drop("DROP TABLE culprit_queues").await.unwrap();
    list_table_locks(&mut control, &list).await;
    put_the_limit_back(&mut control, limit).await;
    control.disconnect().await.unwrap();
}

/// MySQL 5.7 and MariaDB start without the list. Then it's one incident as well, and it says what is missing. Whoever turns
/// the list on doesn't get a second one.
#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn without_the_list_of_table_locks_everybody_is_in_one_incident_that_goes_on_when_it_is_turned_on() {
    let fixture = OwnedServer::open();
    let mut control = fixture.control().await;
    let list = list_table_locks(&mut control, "NO").await;
    make_the_table(&mut control).await;
    let mut line = Queue::behind_a_change(&fixture, WorksIn::TheSame, 20).await;
    let mut captures = OwnedCaptures::new().unwrap();
    let mut checkpoint: Option<DiagnosticCheckpoint> = None;
    let mut ids = BTreeSet::new();
    for sample in 1..=4 {
        if sample == 3 {
            // Whoever waits already stays without a line in the list.
            list_table_locks(&mut control, "YES").await;
            line.add_readers(&fixture, 5).await;
        }
        // What is new has to wait for so long that it would be worth an incident of its own.
        tokio::time::sleep(if matches!(sample, 1 | 3) { WORTH_AN_INCIDENT } else { NEXT_POLL }).await;
        let (polled, _) = poll_while_all_wait(&fixture, &mut captures, "without-the-list", &line.waiters).await;
        let coverage = &polled.source().unwrap().observation.activity().unwrap().coverage;
        let refused = (sample < 3).then(|| UnreadAnswer::Refused(Box::new(metadata_locks_not_listed())));
        assert_eq!(coverage.unread_blockers, Vec::from_iter(refused), "poll {sample}");
        let update = incidents(&polled, checkpoint.as_ref());
        let [incident] = update.checkpoint.episodes.as_slice() else {
            panic!("poll {sample}: {} incidents", update.checkpoint.episodes.len())
        };
        let is_named = incident.queue.as_ref().is_some_and(|queue| queue.head.is_some());
        assert!(!is_named && incident.queue.is_some(), "poll {sample}: nobody knows who has the table");
        ids.insert(incident.id.clone());
        checkpoint = Some(update.checkpoint);
    }

    // The next one who reads the table in a transaction is in the list, and so is the next change.
    line.kill_the_waiters(&mut control).await;
    let mut next = Queue { holder: fixture.control().await, waiters: Vec::new(), waiting: JoinSet::new() };
    for sql in ["USE culprit_smoke", "START TRANSACTION", "SELECT COUNT(*) FROM culprit_queues"] {
        next.holder.query_drop(sql).await.unwrap();
    }
    line.end().await;
    next.change_the_table(&fixture, 20).await;
    tokio::time::sleep(WORTH_AN_INCIDENT).await;
    let (polled, _) = poll_while_all_wait(&fixture, &mut captures, "without-the-list", &next.waiters).await;
    let update = incidents(&polled, checkpoint.as_ref());
    assert_eq!(blamed(&update.checkpoint), BTreeSet::from([next.holder.id().to_string()]));
    ids.extend(update.checkpoint.episodes.iter().map(|episode| episode.id.clone()));
    assert_eq!(ids.len(), 1, "the same incident goes on: {ids:?}");
    next.end().await;
    control.query_drop("DROP TABLE culprit_queues").await.unwrap();
    list_table_locks(&mut control, &list).await;
    control.disconnect().await.unwrap();
}
