use crate::activity::reads::{
    held::fixture::{details, metadata as metadata_of_session, with_session},
    roster::fixture::poll,
};
use crate::instance::fixture::{epoch, metadata};
use crate::local_source::Context;
use crate::reads::{Answers, CUSTOMER_VALUE, failing_with};
use crate::request_work::mssql_request_statement_identity;
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::{FakeRead, refused_only_this_statement};
use crate::session::{ReadError, ReadResult, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::{ActivityKey, NativeActivityIdentity, NativeIdentity};
use culprit_protocol::request_work::{NativeRequestOrigin, RequestOrigin};
use culprit_protocol::{CollectionTarget, SourceShutdown};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

pub const SQL: &str = "SELECT id FROM dbo.items WHERE secret='private-current-request-secret'";

pub const XML: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM dbo.items WHERE secret='private-current-request-secret'" /></Statements></Batch></BatchSequence></ShowPlanXML>"#;

pub fn authority(at: &str, role: Option<&str>) -> NativeRow {
    replace(
        &crate::activity::reads::held::database_context::fixture::row(3),
        &[
            ("observed_at", Val::Text(at.into())),
            ("updateability", role.map(|v| Val::Text(v.into())).unwrap_or(Val::Null)),
        ],
    )
}

#[derive(Default)]
pub struct Trace {
    pub calls: Mutex<Vec<String>>,
    pub closes: AtomicU32,
    pub retired_after_error: AtomicBool,
    pub reads_requiring_replacement: AtomicU32,
}

pub struct Io {
    pub inner: FakeRead,
    pub trace: Arc<Trace>,
    pub generation: Option<u64>,
    pub change_at: Option<u32>,
}

#[async_trait::async_trait]
impl SqlServerSession for Io {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::test_support::engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<Vec<NativeRow>> {
        self.trace.calls.lock().unwrap().push(sql.into());
        // ReadSession keeps its client after a refused statement and retires it on any other Source error. Record any
        // later invocation that would require replacement acquisition; this fake never opens a connection.
        if self.trace.retired_after_error.load(Ordering::SeqCst) {
            self.trace.reads_requiring_replacement.fetch_add(1, Ordering::SeqCst);
        }
        let result = self.inner.query(sql, parameters, limit).await;
        if matches!(&result, Err(error @ ReadError::Source(_)) if !refused_only_this_statement(error)) {
            self.trace.retired_after_error.store(true, Ordering::SeqCst);
        }
        result
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        self.generation.map(|n| n + u64::from(self.change_at.is_some_and(|at| self.queries() >= at)))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.trace.closes.fetch_add(1, Ordering::SeqCst);
        self.inner.close().await
    }
}

pub fn io(replies: Vec<ReadResult<Vec<NativeRow>>>) -> Io {
    Io { inner: FakeRead::new(replies), trace: Arc::default(), generation: Some(1), change_at: None }
}

pub async fn native_origin() -> NativeRequestOrigin {
    native_origin_for_role(true).await
}

pub async fn native_origin_for_role(writable: bool) -> NativeRequestOrigin {
    native_origin_for_statement(writable, None).await
}

pub async fn native_origin_for_statement(writable: bool, statement: Option<&NativeIdentity>) -> NativeRequestOrigin {
    let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
    let mut reader =
        io(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![authority("2020-01-01T06:00:00Z", Some(role))])]);
    origin_on(&Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap(), statement)
}

/// The request that these fixtures select, as this server's database ran it.
pub fn origin_on(owner: &Context, statement: Option<&NativeIdentity>) -> NativeRequestOrigin {
    let target: CollectionTarget = owner.activity.database.clone().into();
    let partition = owner.source_partition().unwrap();
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T04:00:00.0030000".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "2020-01-01T05:59:00.0030000".into() }),
        transaction: None,
    };
    let statement_identity =
        statement.cloned().unwrap_or_else(|| mssql_request_statement_identity("AABB", 0, -1, 7).unwrap());
    RequestOrigin {
        target: &target,
        partition: &partition,
        database_writable: owner.activity.writable,
        observed_at: "2020-01-01T05:59:59Z",
        actor: &actor,
        statement_identity: Some(&statement_identity),
        code: None,
    }
    .into_owned()
}

/// A poll that sees the request which these fixtures select.
pub fn running(role: &str) -> Answers {
    poll(vec![request(role)])
}

/// The same request after so long that the poll keeps the name of its plan.
pub fn running_for_long(role: &str) -> Answers {
    let seen = with_session(&request(role), "running");
    poll(vec![replace(&seen, &[("request_plan_handle", Val::Text("CCDD".into()))])])
}

fn request(role: &str) -> NativeRow {
    let request = [
        ("session_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
        ("request_generation", Val::Text("2020-01-01T05:59:00.0030000".into())),
        ("sql_handle", Val::Text("AABB".into())),
        ("wait_type", Val::Text("CXCONSUMER".into())),
        ("blocking_session_id", Val::Int(0)),
        ("updateability", Val::Text(role.into())),
    ];
    replace(&metadata_of_session(42), &request)
}

/// The same cache row with another statement and plan.
pub fn with_texts(cache: &NativeRow, sql: &str, xml: &str) -> NativeRow {
    let bytes = |text: &str| Val::Int((text.encode_utf16().count() * 2) as i64);
    replace(
        cache,
        &[
            ("plan_bytes", bytes(xml)),
            ("plan", Val::Text(xml.into())),
            ("statement_bytes", bytes(sql)),
            ("source_text_bytes", bytes(sql)),
            ("text_prefix", Val::Text(sql.into())),
            ("statement", Val::Text(sql.into())),
        ],
    )
}

/// The first plan is still in its first run, and the second one has a finished run.
pub fn recordings() -> Vec<Answers> {
    let ran = |text: &str| text.replace("private-current-request-secret", CUSTOMER_VALUE);
    let plan = with_texts(&text_of("2020-01-01T06:00:00Z"), &ran(SQL), &ran(XML));
    let tempdb_is_full = || failing_with(1105);
    [(vec![plan.clone()], vec![]), (vec![plan], vec![finished_runs(4)]), (tempdb_is_full(), vec![])]
        .map(|(plan, finished)| {
            let mut answers = running("READ_WRITE");
            answers.extend([
                (&["work_elapsed_ms"] as &[_], vec![point("2020-01-01T06:00:00Z")]),
                (&["sys.dm_exec_text_query_plan"], plan),
                (&["sys.dm_exec_query_stats"], finished),
                (&["SUBSTRING(wanted.record"], vec![details(0, &ran(SQL))]),
            ]);
            answers
        })
        .into()
}

pub fn point(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(0)),
        ("observed_at", Val::Text(at.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("checked_session_id", Val::Int(42)),
        ("checked_session_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
        ("checked_request_id", Val::Int(0)),
        ("checked_request_generation", Val::Text("2020-01-01T05:59:00.0030000".into())),
        ("checked_sql_handle", Val::Text("AABB".into())),
        ("checked_begin", Val::Int(0)),
        ("checked_end", Val::Int(-1)),
        ("checked_database_id", Val::Int(7)),
        ("checked_plan_handle", Val::Text("CCDD".into())),
        ("checked_query_hash", Val::Text("0123456789ABCDEF".into())),
        ("checked_plan_hash", Val::Text("0123456789ABCDEF".into())),
        ("checked_wait_type", Val::Null),
        ("checked_wait_resource", Val::Null),
        ("work_database_id", Val::Int(7)),
        ("work_database_name", Val::Text("shop".into())),
        ("work_updateability", Val::Text("READ_WRITE".into())),
        ("work_elapsed_ms", Val::Int(60000)),
        ("work_cpu_ms", Val::Int(3200)),
        ("work_reads", Val::Int(9007199254740993)),
        ("work_writes", Val::Int(0)),
        ("work_logical_reads", Val::Null),
        ("work_rows_returned", Val::Int(42)),
    ])
}

pub fn cache(at: &str, generation: i64) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(0)),
        ("observed_at", Val::Text(at.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("plan_handle", Val::Text("0xCCDD".into())),
        ("sql_handle", Val::Text("0xAABB".into())),
        ("statement_start_offset", Val::Int(0)),
        ("statement_end_offset", Val::Int(-1)),
        ("creation_time", Val::Text("2020-01-01T05:59:00.003".into())),
        ("plan_generation_num", Val::Int(generation)),
        ("database_id", Val::Int(7)),
        ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
        ("source_text_bytes", Val::Int((SQL.encode_utf16().count() * 2) as i64)),
        ("text_complete", Val::Bool(true)),
        ("text_prefix", Val::Text(SQL.into())),
        ("engine_internal", Val::Int(0)),
        ("cloud_internal", Val::Int(0)),
        ("statement_bytes", Val::Int((SQL.encode_utf16().count() * 2) as i64)),
        ("statement", Val::Text(SQL.into())),
        ("plan_bytes", Val::Int((XML.encode_utf16().count() * 2) as i64)),
        ("plan", Val::Text(XML.into())),
        ("statement_changing", Val::Bool(false)),
        ("plan_changing", Val::Bool(false)),
        ("encrypted", Val::Bool(false)),
    ])
}

const OF_FINISHED_RUNS: [&str; 7] = [
    "plan_handle",
    "sql_handle",
    "statement_start_offset",
    "statement_end_offset",
    "creation_time",
    "plan_generation_num",
    "query_hash",
];

/// The same plan during its first run. sys.dm_exec_query_stats gets its row only when a run has ended.
pub fn without_finished_run(row: &NativeRow) -> NativeRow {
    replace(row, &OF_FINISHED_RUNS.map(|column| (column, Val::Null)))
}

/// The text and the plan of the request, from a read that asks for the finished runs later.
pub fn text_of(at: &str) -> NativeRow {
    text_only(&cache(at, 4))
}

pub fn finished_runs(generation: i64) -> NativeRow {
    runs_in(&cache("2020-01-01T06:00:00Z", generation)).pop().unwrap()
}

/// What the same row shows if only the text and the plan are asked for.
pub fn text_only(row: &NativeRow) -> NativeRow {
    let columns = row.columns().filter(|(name, _)| !OF_FINISHED_RUNS.contains(name));
    NativeRow::of(&columns.map(|(name, value)| (name, value.clone())).collect::<Vec<_>>())
}

/// The finished runs in the same row. Nothing if none has finished.
pub fn runs_in(row: &NativeRow) -> Vec<NativeRow> {
    let columns = row.columns().filter(|(name, _)| OF_FINISHED_RUNS.contains(name));
    let mut columns: Vec<_> = columns.map(|(name, value)| (name, value.clone())).collect();
    if columns.iter().any(|(name, value)| *name == "plan_generation_num" && matches!(value, Val::Null)) {
        return vec![];
    }
    columns.push(("compiled_later", Val::Bool(false)));
    vec![NativeRow::of(&columns)]
}

pub fn replies() -> Vec<ReadResult<Vec<NativeRow>>> {
    vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z", Some("READ_WRITE"))]),
        Ok(vec![point("2020-01-01T06:00:00.1Z")]),
        Ok(vec![text_of("2020-01-01T06:00:00.2Z")]),
        Ok(vec![text_of("2020-01-01T06:00:00.3Z")]),
        Ok(vec![point("2020-01-01T06:00:00.4Z")]),
        Ok(vec![finished_runs(4)]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:01Z", Some("READ_WRITE"))]),
    ]
}

pub const MAX_REQUEST_CAPTURE_FUTURE_BYTES: usize = 4 * 1024;
