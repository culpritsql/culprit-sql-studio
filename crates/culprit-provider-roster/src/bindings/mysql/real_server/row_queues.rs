//! Everybody who waits for one row is one incident, which names who has it and what that session ran.
use super::*;
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_mysql_knowledge::reads::{Flavor, innodb_copy::RENEWED_AFTER};
use culprit_protocol::{
    ActivityWaitOwner, MAX_BLOCKING_PARTICIPANTS,
    activity::{FIRST_OF_EACH_KIND, PreviousRequest},
    collector_fleet::ActivityPolicy,
};
use futures_util::{StreamExt as _, stream};
use std::{collections::BTreeSet, time::Duration};
use support::{Conn, Queryable};
use tokio::task::JoinSet;

#[path = "poll_cost.rs"]
mod poll_cost;
#[path = "table_queues.rs"]
mod table_queues;
#[path = "unshown_statements.rs"]
mod unshown_statements;

/// The server is told to do without InnoDB's lists while more than 200 wait.
const TOO_MANY_FOR_THE_LIST: usize = 220;

/// When everybody has begun to wait, the wait is worth an incident after this time.
const WORTH_AN_INCIDENT: Duration = Duration::from_millis(WaitLimit::WAIT.lasts_ms + 200);
/// An incident goes on with the next poll, whenever that comes. InnoDB only has to make a new copy of its lists for it.
const NEXT_POLL: Duration = RENEWED_AFTER;

/// Hundreds of sessions connect faster together than one after another. This is no more than the server takes in at once.
const CONNECT_TOGETHER: usize = 16;

/// The statement of whoever has the row. It names the database, so it works from any other one too.
const CHANGES_A_ROW: &str = "UPDATE culprit_smoke.culprit_queues";

/// What the process list says of somebody who waits for a row: this statement is at work.
const WORKS: &str = "INFO LIKE '%culprit_queues%'";

/// So whoever has the row has to come first in the answer to a question.
const MORE_THAN_AN_ANSWER_NAMES: usize = MAX_BLOCKING_PARTICIPANTS as usize + 5;

/// A list with less room than sessions that wait. The first of each kind still have their place in it.
const SHORT_LIST: u32 = 2 * FIRST_OF_EACH_KIND as u32;
/// MariaDB is still asked for InnoDB's lists with so many. Without them nobody knows which idle session has the row.
const MORE_THAN_A_SHORT_LIST: usize = SHORT_LIST as usize + 20;

/// Which database a session has chosen that holds up others. A poll has only the sessions of its own database, so whoever is
/// in the way has to be found by the lock.
#[derive(Clone, Copy, Debug)]
enum WorksIn {
    TheSame,
    Another,
    None,
}

impl WorksIn {
    async fn open(self, fixture: &OwnedServer) -> Conn {
        let mut session = fixture.control().await;
        match self {
            Self::TheSame => session.query_drop("USE culprit_smoke").await.unwrap(),
            Self::Another => session.query_drop("USE mysql").await.unwrap(),
            Self::None => {}
        }
        let chosen: Option<Option<String>> = session.query_first("SELECT DATABASE()").await.unwrap();
        let expected = match self {
            Self::TheSame => Some("culprit_smoke"),
            Self::Another => Some("mysql"),
            Self::None => None,
        };
        assert_eq!(chosen.flatten().as_deref(), expected);
        session
    }
}

/// Somebody who changed a row and does nothing more, and everybody who waits for that row.
struct Queue {
    holder: Conn,
    waiters: Vec<u32>,
    waiting: JoinSet<()>,
}

impl Queue {
    async fn behind_row(fixture: &OwnedServer, works_in: WorksIn, row: usize, waiters: usize) -> Self {
        let mut holder = works_in.open(fixture).await;
        holder.query_drop("START TRANSACTION").await.unwrap();
        holder.query_drop(format!("{CHANGES_A_ROW} SET n=n+100 WHERE id={row}")).await.unwrap();
        let mut queue = Self { holder, waiters: Vec::new(), waiting: JoinSet::new() };
        queue.add_many(fixture, waiters, &format!("UPDATE culprit_queues SET n=n+1 WHERE id={row}")).await;
        queue
    }

    async fn add_many(&mut self, fixture: &OwnedServer, sessions: usize, statement: &str) {
        let mut connected = stream::iter(0..sessions).map(|_| fixture.control()).buffer_unordered(CONNECT_TOGETHER);
        while let Some(waiter) = connected.next().await {
            self.wait(waiter, statement.into());
        }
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

    /// Waits until the server says it of each of them. On a busy machine that takes hundreds of sessions several seconds,
    /// and a poll that comes earlier is right not to call them blocked.
    async fn until_everybody(&self, does: &str, fixture: &OwnedServer) {
        let mut control = fixture.control().await;
        until(&mut control, &self.waiters, does, self.waiters.len()).await;
        control.disconnect().await.unwrap();
    }

    async fn end(mut self) {
        self.holder.query_drop("ROLLBACK").await.unwrap();
        self.waiting.join_all().await;
        self.holder.disconnect().await.unwrap();
    }
}

/// Waits until the process list says this of so many of these sessions.
async fn until(control: &mut Conn, sessions: &[u32], does: &str, expected: usize) {
    if sessions.is_empty() {
        return;
    }
    let ids = sessions.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let count = format!("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID IN ({ids}) AND {does}");
    let mut there = 0;
    for _ in 0..600 {
        there = control.query_first::<usize, _>(&count).await.unwrap().unwrap();
        if there == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{there} and not {expected} of {} sessions are there with {does} after a minute", sessions.len());
}

/// Kills these in this order, and waits until the server has ended them. One that has just ended can't be killed any more.
async fn kill(control: &mut Conn, sessions: &[u32]) {
    for id in sessions {
        let _ = control.query_drop(format!("KILL {id}")).await;
    }
    until(control, sessions, "TRUE", 0).await;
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

/// When a test fails, the server doesn't see that its clients are gone, and a long statement keeps the table. So whoever
/// comes next ends it, instead of waiting for it.
async fn make_the_table(control: &mut Conn) {
    let left = format!("SELECT ID FROM information_schema.PROCESSLIST WHERE ID<>CONNECTION_ID() AND {WORKS}");
    let left: Vec<u32> = control.query(left).await.unwrap();
    kill(control, &left).await;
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

/// The crowd doesn't push out whoever has the row, nor a long statement that waits for nobody.
async fn a_short_list_still_has_who_explains_them(fixture: &OwnedServer, captures: &mut OwnedCaptures, line: &Queue) {
    let mut long = Queue { holder: fixture.control().await, waiters: Vec::new(), waiting: JoinSet::new() };
    long.holder.query_drop("START TRANSACTION").await.unwrap();
    long.add(fixture, "SELECT SLEEP(600), 'culprit_queues'".into()).await;
    long.until_everybody(WORKS, fixture).await;
    let mut request = poll();
    request.budget.max_snapshot_rows = SHORT_LIST;
    let polled = fixture.capture_request(captures, "short-list", request).await;
    let session = |record: &TelemetryRecord| match record {
        TelemetryRecord::Activity(row) => row.key.session.id.clone(),
        other => panic!("a poll has only sessions: {other:?}"),
    };
    let listed: BTreeSet<_> = polled.records.iter().map(|record| session(&record.record)).collect();
    assert_eq!(listed.len(), SHORT_LIST as usize);
    let coverage = &polled.source().unwrap().observation.activity().unwrap().coverage;
    assert_eq!(coverage.stopped, Some(CollectionStop::RowLimit), "the list says that it lacks some");
    let mut control = fixture.control().await;
    let version: String = control.query_first("SELECT VERSION()").await.unwrap().unwrap();
    // MySQL 5.7 can't number the sessions of a kind, so there those who wait fill the list.
    let numbers = Flavor::of_version(&version).has_window_functions(&version);
    for (who, id) in [("who has the row", line.holder.id()), ("the long statement", long.waiters[0])] {
        assert_eq!(listed.contains(&id.to_string()), numbers, "{who} on {version}: {listed:?}");
    }
    kill(&mut control, &long.waiters).await;
    control.disconnect().await.unwrap();
    long.end().await;
}

/// So many wait that MariaDB and MySQL 5.7 aren't asked who has a transaction open, and the list has less room than that.
/// The incident still names who has the row, and its question finds that session although the list doesn't have it.
async fn a_cut_list_of_too_many_names_who_has_the_row(
    fixture: &OwnedServer,
    captures: &mut OwnedCaptures,
    holders: &BTreeSet<String>,
) {
    let mut request = poll();
    request.budget.max_snapshot_rows = SHORT_LIST;
    let polled = fixture.capture_request(captures, "cut-list", request).await;
    assert_eq!(polled.records.len(), SHORT_LIST as usize);
    let update = incidents(&polled, None);
    assert_eq!(&blamed(&update.checkpoint), holders);
    let mut answered = BTreeSet::new();
    for (_, focus) in update.focuses {
        let answer = fixture.capture_request(captures, "cut-list", who_blocks_whom(focus)).await;
        answered.extend(holders.iter().filter(|holder| ran_last(&answer, holder).is_some()).cloned());
    }
    assert_eq!(&answered, holders, "what each of them ran");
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

/// The login and the host that the answer to a question gives for this session.
fn client_of(answer: &Captured, session: &str) -> Option<(String, String)> {
    answer.records.iter().find_map(|record| {
        let TelemetryRecord::Activity(row) = &record.record else { return None };
        let client = row.client.as_ref().filter(|_| row.key.session.id == session)?;
        Some((client.user.as_ref()?.to_string(), client.host.as_ref()?.to_string()))
    })
}

fn login_of(fixture: &OwnedServer) -> String {
    fixture.specification.user.clone().expect("the fixture has a login")
}

#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn everybody_who_waits_for_a_row_is_one_incident_that_names_who_has_it_and_its_statement() {
    let fixture = OwnedServer::open();
    let mut control = fixture.control().await;
    let limit = let_connect(&mut control, 400).await;
    make_the_table(&mut control).await;
    for (works_in, queues, waiters) in [
        (WorksIn::None, 1, 50),
        (WorksIn::Another, 2, 25),
        (WorksIn::TheSame, 1, MORE_THAN_A_SHORT_LIST),
        (WorksIn::None, 1, TOO_MANY_FOR_THE_LIST),
    ] {
        let case = format!("{queues} queues of {waiters}, the holder works in {works_in:?}");
        let mut captures = OwnedCaptures::new().unwrap();
        let mut lines = Vec::new();
        for row in 1..=queues {
            lines.push(Queue::behind_row(&fixture, works_in, row, waiters).await);
        }
        let holders: BTreeSet<_> = lines.iter().map(|line| line.holder.id().to_string()).collect();
        for line in &lines {
            line.until_everybody(WORKS, &fixture).await;
        }
        let (mut checkpoint, mut first): (Option<DiagnosticCheckpoint>, Option<BTreeSet<String>>) = (None, None);
        for sample in 1..=3 {
            tokio::time::sleep(if sample == 1 { WORTH_AN_INCIDENT } else { NEXT_POLL }).await;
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
                    answered.extend(
                        holders.iter().filter_map(|holder| {
                            Some((holder, ran_last(&answer, holder)?, client_of(&answer, holder)?))
                        }),
                    );
                }
                assert_eq!(answered.len(), queues, "{case}: what each of them ran, and not {answered:?}");
                let is_whole = |(_, sql, (login, host)): &(_, String, (String, String))| {
                    sql.starts_with(CHANGES_A_ROW) && *login == login_of(&fixture) && !host.is_empty()
                };
                assert!(answered.iter().all(is_whole), "{case}: {answered:?}");
            }
            checkpoint = Some(update.checkpoint);
        }
        live_shows_who_has_the_row(&fixture, &lines, &case).await;
        if waiters == MORE_THAN_A_SHORT_LIST {
            a_short_list_still_has_who_explains_them(&fixture, &mut captures, &lines[0]).await;
        }
        if waiters == TOO_MANY_FOR_THE_LIST {
            a_cut_list_of_too_many_names_who_has_the_row(&fixture, &mut captures, &holders).await;
            // Fewer wait now, so the server's list is asked again.
            kill(&mut control, &lines[0].waiters[..waiters / 2]).await;
            tokio::time::sleep(NEXT_POLL).await;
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

/// The server ends its status text at 1 MiB. With narrow rows that takes about 1,300 sessions that wait. It prints the row
/// that each of them waits for, so a wide row fills the text with far fewer. Only a copy of the table has the new columns in
/// its old rows.
#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn a_status_text_that_the_server_cut_still_names_who_has_the_row() {
    const COLUMNS: usize = 60;
    /// The headline of the list goes together with its beginning.
    const LEFT_OUT: &str = "\n... truncated...\n";
    let fixture = OwnedServer::open();
    let mut control = fixture.control().await;
    let version: String = control.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let limit = let_connect(&mut control, 400).await;
    make_the_table(&mut control).await;
    let wide: Vec<_> = (0..COLUMNS).map(|at| format!("ADD c{at} CHAR(30) NOT NULL DEFAULT '{:x<30}'", "")).collect();
    control.query_drop(format!("ALTER TABLE culprit_queues {}, ALGORITHM=COPY", wide.join(","))).await.unwrap();
    // Only the row of the holder in the poll has room for the number of those who wait.
    let line = Queue::behind_row(&fixture, WorksIn::TheSame, 1, TOO_MANY_FOR_THE_LIST).await;
    line.until_everybody(WORKS, &fixture).await;
    tokio::time::sleep(WORTH_AN_INCIDENT).await;

    let (_, _, text): (String, String, String) =
        control.query_first("SHOW ENGINE INNODB STATUS").await.unwrap().unwrap();
    let around = text.find("truncated").map(|at| text.get(at.saturating_sub(200)..at + 400));
    assert!(text.contains(LEFT_OUT), "{version}: {} characters, {around:?}", text.len());

    let mut captures = OwnedCaptures::new().unwrap();
    let polled = fixture.capture_request(&mut captures, "cut-text", poll()).await;
    let holder = line.holder.id().to_string();
    let update = incidents(&polled, None);
    assert_eq!(blamed(&update.checkpoint), BTreeSet::from([holder.clone()]), "{version}");
    let counted = polled.records.iter().find_map(|record| match &record.record {
        TelemetryRecord::Activity(row) if row.key.session.id == holder => row.counted_waiters(),
        _ => None,
    });
    // MySQL 8 is asked for its lists instead, and they have everybody.
    let reads_the_text = Flavor::of_version(&version) == Flavor::Mariadb || version.starts_with("5.7.");
    assert_eq!(counted.is_some(), reads_the_text, "{version}: {counted:?}");
    if let Some(counted) = counted {
        let listed = text.matches("\nLOCK WAIT ").count();
        assert!((1..TOO_MANY_FOR_THE_LIST).contains(&listed), "{version}: {listed} are in the text");
        // Whoever stands where the server cut has only a part of its lines there.
        assert!(listed.abs_diff(counted.at_least as usize) <= 1, "{version}: {listed} and not {counted:?}");
    }
    line.end().await;
    control.query_drop("DROP TABLE culprit_queues").await.unwrap();
    put_the_limit_back(&mut control, limit).await;
    control.disconnect().await.unwrap();
}

/// The server makes its list of the sessions and that of their statements one after the other. A statement that ends in
/// between is no gap, so a server with much short work doesn't keep its incidents open.
#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture"]
async fn a_poll_of_sessions_with_short_statements_is_complete() {
    const SESSIONS: usize = 20;
    const POLLS: usize = 50;
    let fixture = OwnedServer::open();
    let mut control = fixture.control().await;
    let version: String = control.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let mut work = JoinSet::new();
    for _ in 0..SESSIONS {
        let mut session = fixture.control().await;
        session.query_drop("USE culprit_smoke").await.unwrap();
        work.spawn(async move {
            loop {
                // It ends as often as a short statement and computes nothing. With all processors busy, the server would
                // accept no connection in time.
                session.query_drop("SELECT SLEEP(0.005)").await.unwrap();
            }
        });
    }
    let mut captures = OwnedCaptures::new().unwrap();
    let (mut partial, mut at_work) = (Vec::new(), 0);
    for _ in 0..POLLS {
        let polled = fixture.capture_request(&mut captures, "short-statements", poll()).await;
        let frame = polled.source().unwrap().observation.activity().unwrap();
        at_work += frame.observations;
        if !frame.can_show_absence() {
            partial.push(frame.coverage.clone());
        }
    }
    work.shutdown().await;
    control.disconnect().await.unwrap();
    assert!(partial.is_empty(), "{version}: {} of {POLLS} polls lack something: {partial:#?}", partial.len());
    // While a statement begins or ends, the server's list has no database for its session, so a poll can lack that one. Whoever
    // waits is in the middle of a statement.
    let most = POLLS * SESSIONS;
    assert!(at_work as usize >= most - most / 20, "{version}: the polls saw {at_work} sessions together, not {most}");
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
    line.until_everybody(WORKS, &fixture).await;
    for sample in 1..=3 {
        tokio::time::sleep(if sample == 1 { WORTH_AN_INCIDENT } else { NEXT_POLL }).await;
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
    let mut line = Queue::behind_row(&fixture, WorksIn::TheSame, 1, 0).await;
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
    line.until_everybody(WORKS, &fixture).await;
    for sample in 1..=2 {
        tokio::time::sleep(if sample == 1 { WORTH_AN_INCIDENT } else { NEXT_POLL }).await;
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
