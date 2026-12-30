use crate::activity::MssqlActivityPoint;
use crate::activity::blocking::BlockingLookup;
use crate::activity::reads::held::database_context::fixture::row as authority;
use crate::activity::reads::held::fixture::{details, metadata, with_session};
use crate::activity::reads::held::page_targets::fixture::participant;
use crate::activity::reads::held::{ActivityReader, IdentityDetail, ReadOptions};
use crate::activity::reads::roster::fixture::position;
use crate::instance::fixture::{epoch, metadata as platform};
use crate::reads::CUSTOMER_VALUE;
use crate::resources::reads::history::fixture::instance_pressure_row;
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_protocol::activity::{ActivityFrame, ActivityWaitOwner, ChainMember};
use culprit_protocol::request_work::RequestOrigin;
use culprit_protocol::{CollectionBudget, SourceShutdown};

pub fn waiter() -> NativeRow {
    replace(&metadata(42), &[("edition", Val::Int(3)), ("major", Val::Int(16)), ("replica_id", Val::Null)])
}

pub fn owner() -> NativeRow {
    replace(
        &metadata(55),
        &[
            ("edition", Val::Int(3)),
            ("major", Val::Int(16)),
            ("replica_id", Val::Null),
            ("request_id", Val::Null),
            ("request_generation", Val::Null),
            ("request_database_id", Val::Null),
            ("state", Val::Text("sleeping".into())),
            ("no_current_request", Val::Int(1)),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
        ],
    )
}

/// The poll that sees who waits for whom, and the text of the waiter's client.
pub fn recorded_statements() -> Vec<crate::reads::Answers> {
    // Only Azure SQL Database names a replica.
    let replica = ("replica_id", metadata(42).get("replica_id").unwrap().clone());
    let sessions = [waiter(), owner()].map(|row| replace(&row, &[replica.clone()]));
    let mut answers = crate::activity::reads::roster::fixture::poll(sessions.into());
    answers.push((&["sys.dm_exec_sql_text("], vec![details(0, &format!("SELECT '{CUSTOMER_VALUE}'"))]));
    vec![answers]
}

pub fn bound() -> Vec<ReadResult<Vec<NativeRow>>> {
    vec![Ok(vec![platform()]), Ok(vec![epoch(100)]), Ok(vec![replace(&authority(3), &[("replica_id", Val::Null)])])]
}

/// The three initial identity replies precede the load check and the list of sessions.
pub const LOAD: usize = 3;
pub const SESSIONS: usize = LOAD + 1;

pub type Reply = ReadResult<Vec<NativeRow>>;

/// The answers to one follow-up. A test names them, and only this knows in which order the reader asks.
pub struct Answers {
    /// Which server and which database it is, before and after the graph.
    pub server: fn() -> Vec<Reply>,
    /// How much the server has to do, before anybody asks about its sessions.
    pub load: Reply,
    pub sessions: Reply,
    /// Two lists that have to agree, or none.
    pub locks: Vec<Reply>,
    /// What the request that waits does now, if it is still there.
    pub check: Option<Reply>,
    /// The texts, who took the lock and the name of what was locked, as far as somebody asks for them.
    pub parts: Vec<Reply>,
}

impl Answers {
    pub fn in_order(self) -> Vec<Reply> {
        let Self { server, load, sessions, locks, check, parts } = self;
        let mut replies = server();
        replies.extend([load, sessions]);
        replies.extend(check);
        replies.extend(server());
        let mut parts = parts.into_iter();
        replies.extend(parts.next());
        if !locks.is_empty() {
            replies.extend(locks);
            replies.extend(server());
        }
        replies.extend(parts);
        replies
    }
}

pub fn replies(rows: Vec<NativeRow>, observed: bool, enrich: bool) -> Vec<Reply> {
    let nobody = || vec![replace(&authority(3), &[("replica_id", Val::Null)])];
    let check = observed.then(|| Ok(vec![participant(position(&rows, "42"), &waiter())]));
    let text = || Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")]);
    Answers {
        server: bound,
        load: Ok(vec![instance_pressure_row()]),
        sessions: Ok(if rows.is_empty() { nobody() } else { rows }),
        locks: Vec::new(),
        check,
        parts: enrich.then(text).into_iter().collect(),
    }
    .in_order()
}

/// Edition, version and replica.
pub type Server<'a> = (i64, i64, Option<&'a str>);

/// The same rows from a server of another edition and version. Every row names both.
pub fn from_server(
    (edition, major, replica): Server<'_>,
    replies: Vec<ReadResult<Vec<NativeRow>>>,
) -> Vec<ReadResult<Vec<NativeRow>>> {
    let replica = replica.map_or(Val::Null, |id| Val::Text(id.into()));
    let named = |row: &NativeRow| {
        let has = |name| row.columns().any(|(column, _)| column == name);
        let major = if has("server_name") { Val::Text(major.to_string()) } else { Val::Int(major) };
        let named = [("edition", Val::Int(edition)), ("major", major), ("replica_id", replica.clone())];
        let named = named.into_iter().filter(|(name, _)| has(name)).collect::<Vec<_>>();
        replace(row, &named)
    };
    replies.into_iter().map(|reply| reply.map(|rows| rows.iter().map(named).collect())).collect()
}

pub fn reader(replies: Vec<ReadResult<Vec<NativeRow>>>, budget: CollectionBudget) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        FakeRead::new(replies),
        ReadOptions { budget, identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    )
}

pub async fn native_lookup() -> BlockingLookup {
    lookup_of(waiter()).await
}

/// What a poll makes of these sessions.
pub async fn poll(sessions: Vec<NativeRow>) -> ActivityFrame<MssqlActivityPoint> {
    poll_of((3, 16, None), sessions).await
}

/// What the catalog calls the object of the lock at this place.
pub fn locked_object(ordinal: i64, name: &str, index: Option<&str>, kind: &str) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(ordinal)),
        ("name", Val::Text(name.into())),
        ("index_name", index.map_or(Val::Null, |index| Val::Text(index.into()))),
        ("type", Val::Text(kind.into())),
        ("read_at", Val::Text("2026-11-13T11:00:02.1234567Z".into())),
    ])
}

/// What a question about all of them says.
pub async fn asked(sessions: Vec<NativeRow>) -> Vec<ChainMember> {
    poll(sessions).await.rows.iter().map(ChainMember::of).collect()
}

async fn poll_of(server: Server<'_>, sessions: Vec<NativeRow>) -> ActivityFrame<MssqlActivityPoint> {
    let named = |row: &NativeRow| {
        let idle = matches!(row.get("request_id"), Some(Val::Null));
        with_session(row, if idle { "sleeping" } else { "running" })
    };
    let mut values = bound();
    values.push(Ok(sessions.iter().map(named).collect()));
    values.extend(bound());
    let mut original = reader(from_server(server, values), CollectionBudget::default());
    let frame = crate::activity::reads::held::census::capture(&mut original, None).await.unwrap();
    assert_eq!(original.close().await, SourceShutdown::Quiescent);
    frame
}

pub async fn lookup_of(waiter: NativeRow) -> BlockingLookup {
    lookup_from((3, 16, None), waiter).await
}

/// The question that a poll of this server leads to. Another server never answers it.
pub async fn lookup_from(server: Server<'_>, waiter: NativeRow) -> BlockingLookup {
    let frame = poll_of(server, vec![waiter, owner()]).await;
    let current = frame.rows.iter().find(|row| row.key.session.id == "42").unwrap();
    let owners = current.wait.iter().flat_map(|wait| &wait.owners).filter_map(ActivityWaitOwner::session).collect();
    let statement_identity = current.statement_identity.as_ref();
    BlockingLookup {
        recorded: Vec::new(),
        ends: Vec::new(),
        locks: Vec::new(),
        origin: RequestOrigin {
            target: &frame.context.target,
            partition: &frame.context.partition,
            database_writable: frame.snapshot.database_writable,
            observed_at: &frame.snapshot.at,
            actor: &current.key,
            statement_identity,
            code: current.code.as_ref().map(|code| &code.identity),
        }
        .into_owned(),
        epoch: frame.snapshot.epoch.clone().unwrap(),
        query_hash: current.query_hash.clone(),
        owner_sessions: owners,
        waits_for_lock: true,
    }
}
