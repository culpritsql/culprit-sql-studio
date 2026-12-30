use crate::activity::MssqlActivityPoint;
use crate::activity::blocking::BlockingLookup;
use crate::activity::reads::held::database_context::fixture::row as authority;
use crate::activity::reads::held::fixture::{details, metadata, of_procedure, procedure, with_session};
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
    let sessions = [waiter(), owner()].map(|row| replace(&row, std::slice::from_ref(&replica)));
    let mut answers = crate::activity::reads::roster::fixture::poll(sessions.into());
    answers.push((&["sys.dm_exec_sql_text("], vec![details(0, &format!("SELECT '{CUSTOMER_VALUE}'"))]));
    vec![answers]
}

/// A module waits to change a table. A session that is idle in its transaction holds a lock on it.
pub fn chain() -> Vec<NativeRow> {
    let changes = [
        ("sql_handle", procedure()),
        ("wait_type", Val::Text("LCK_M_SCH_M".into())),
        ("wait_resource", Val::Text("OBJECT: 7:245575913:0 ".into())),
        ("blocking_session_id", Val::Int(66)),
    ];
    let idle = [("session_id", Val::Int(66)), ("transaction_id", Val::Int(1066))];
    // Only Azure SQL Database names a replica.
    let replica = ("replica_id", metadata(42).get("replica_id").unwrap().clone());
    let sessions = [(waiter(), &changes[..], "suspended"), (owner(), &idle[..], "sleeping")];
    sessions
        .map(|(row, own, state)| replace(&with_session(&replace(&row, own), state), std::slice::from_ref(&replica)))
        .into()
}

/// The polls that see this chain, and everything that the follow-up asks about it. SQL Server is asked for the texts in
/// another way if nobody in the chain runs a module.
pub fn recorded_chain() -> Vec<crate::reads::Answers> {
    let sql = format!("SELECT '{CUSTOMER_VALUE}'");
    let of_a_module = chain();
    let of_the_client = of_a_module.iter().map(|row| match row.get("request_id") {
        Some(&Val::Null) => row.clone(),
        _ => replace(row, &[("sql_handle", metadata(42).get("sql_handle").unwrap().clone())]),
    });
    let of_the_client = of_the_client.collect();
    vec![seen_as(of_a_module, of_procedure(0, &sql)), seen_as(of_the_client, details(0, &sql))]
}

fn seen_as(sessions: Vec<NativeRow>, text: NativeRow) -> crate::reads::Answers {
    use super::metadata_locks::{
        data::NativeEntry::Lock,
        fixture::{endpoint_of, native_lock, waits_for},
    };
    use crate::request_work::lock_proof::recorded::{recorded, row};
    let [wanted, held] = [native_lock(42, "Sch-M", "WAIT", 42), native_lock(66, "IX", "GRANT", 66)];
    let locks = endpoint_of(&sessions, vec![Lock(wanted.into()), Lock(held.into()), waits_for(42, 66)]);
    // The last request took its lock in the transaction in which the poll saw the idle session.
    let mut taken = recorded("8v");
    taken["locks"][0]["owner_id"] = "1066".into();
    let mut answers: crate::reads::Answers = vec![
        (&["has_service_broker"], vec![row(0, &taken)]),
        (&["@name table("], vec![locked_object(0, "dbo.close_day", None, "P")]),
        (&["@locks table"], locks),
        (&["sys.dm_exec_sql_text("], vec![text]),
        (&["@targets xml=CAST(@P1 AS xml)"], vec![participant(position(&sessions, "42"), &sessions[0])]),
    ];
    answers.extend(crate::activity::reads::roster::fixture::poll(sessions));
    answers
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
