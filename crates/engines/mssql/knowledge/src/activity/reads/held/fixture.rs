use crate::activity::reads::held::{ActivityReader, ReadOptions};
use crate::activity::reads::{IdentityDetail, roster};
use crate::row::{NativeRow, Val};
use crate::session::{ReadResult, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use std::collections::VecDeque;

pub fn metadata(id: i64) -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("major", Val::Int(12)),
        ("server_version", Val::Text("12.0.2000.8".into())),
        ("compatibility_level", Val::Int(150)),
        ("reader_login", Val::Text("monitor".into())),
        ("reader_user", Val::Text("monitor".into())),
        ("database_wide", Val::Int(1)),
        ("database_name", Val::Text("shop".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("replica_id", Val::Text("91487244-730d-4b83-8e49-d482241c7288".into())),
        ("database_edition", Val::Text("Hyperscale".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("native_observed_at", Val::Text("2020-01-01T08:00:00".into())),
        ("session_id", Val::Int(id)),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("request_id", Val::Int(0)),
        ("request_generation", Val::Text("2020-01-01T07:58:00.3066667".into())),
        ("no_current_request", Val::Int(0)),
        ("scope_basis", Val::Int(1)),
        ("session_database", Val::Text("shop".into())),
        ("command", Val::Text("SELECT".into())),
        ("state", Val::Text("suspended".into())),
        ("program_name", Val::Text("app".into())),
        ("login_name", Val::Text("app_user".into())),
        ("host_name", Val::Text("app_host".into())),
        ("open_transaction_count", Val::Int(1)),
        ("transaction_id", Val::Int(123)),
        ("transaction_start", Val::Text("2020-01-01T07:58:30".into())),
        ("elapsed_ms", Val::Int(100_000)),
        ("last_request_start", Val::Text("2020-01-01T07:55:00".into())),
        ("last_request_end", Val::Text("2020-01-01T07:59:00".into())),
        ("session_cpu_ms", Val::Int(1000)),
        ("session_logical_reads", Val::Int(9007199254740993)),
        ("session_physical_reads", Val::Int(100)),
        ("session_writes", Val::Int(200)),
        ("request_cpu_ms", Val::Int(10)),
        ("request_logical_reads", Val::Int(20)),
        ("request_physical_reads", Val::Int(30)),
        ("request_writes", Val::Int(40)),
        ("wait_type", Val::Text("LCK_M_X".into())),
        ("wait_resource", Val::Null),
        ("wait_ms", Val::Int(40_000)),
        ("blocking_session_id", Val::Int(55)),
        ("blocker_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("query_hash", Val::Text("0123456789ABCDEF".into())),
        ("sql_handle", Val::Text("AB".repeat(64))),
        ("statement_start", Val::Int(0)),
        ("statement_end", Val::Int(-1)),
        ("request_database_id", Val::Int(7)),
    ])
}

/// SQL Server shows a request like this when its last statement has ended while the request itself still waits.
pub fn awaiting_command(row: &NativeRow) -> NativeRow {
    crate::row::replace(
        row,
        &[
            ("command", Val::Text("AWAITING COMMAND".into())),
            ("query_hash", Val::Null),
            ("sql_handle", Val::Null),
            ("statement_start", Val::Null),
            ("statement_end", Val::Null),
        ],
    )
}

/// SQL Server shows a request like this while it still compiles its batch, or after the last statement of a procedure: it
/// names the text, but no statement in it.
pub fn without_statement(row: &NativeRow) -> NativeRow {
    crate::row::replace(
        row,
        &[("query_hash", Val::Null), ("statement_start", Val::Int(-1)), ("statement_end", Val::Int(-1))],
    )
}

pub fn waiter_row() -> NativeRow {
    crate::row::replace(
        &metadata(42),
        &[
            ("wait_type", Val::Text(crate::activity::waits::COMPILATION_ADMISSION_WAIT.into())),
            ("blocking_session_id", Val::Int(0)),
        ],
    )
}

/// The text with this ordinal. Rows that run the same statement share one.
pub fn details(ordinal: i64, sql: &str) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(ordinal)),
        ("missing", Val::Null),
        ("encrypted", Val::Bool(false)),
        ("bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
        ("payload", Val::Text(sql.into())),
        ("module_name", Val::Null),
        ("last_handle", Val::Null),
        ("last_database", Val::Null),
    ])
}

/// A text of the [`procedure`], if the login may see its name.
pub fn of_procedure(ordinal: i64, sql: &str) -> NativeRow {
    crate::row::replace(&details(ordinal, sql), &[("module_name", Val::Text("dbo.place_order".into()))])
}

/// What a text is that SQL Server no longer keeps.
pub fn gone(ordinal: i64) -> NativeRow {
    crate::row::replace(
        &details(ordinal, ""),
        &[("encrypted", Val::Null), ("bytes", Val::Null), ("payload", Val::Null)],
    )
}

/// The handle of a procedure in the database of these rows. It has the numbers of both.
pub fn procedure() -> Val {
    Val::Text(format!("{PROCEDURE}{}", "00".repeat(56)))
}

/// How that handle begins.
pub const PROCEDURE: &str = "03000500E1A3B20E";

/// The same row with a statement of its own.
pub fn running(row: &NativeRow, handle: &str) -> NativeRow {
    crate::row::replace(row, &[("sql_handle", Val::Text(handle.into()))])
}

pub fn authority(row: &NativeRow) -> NativeRow {
    let mut columns: Vec<_> = row.columns().map(|(name, value)| (name, value.clone())).collect();
    columns.extend([
        ("selected_database_id", Val::Int(7)),
        ("catalog_database_id", Val::Int(7)),
        ("catalog_database_name", Val::Text(crate::row::text(row, "database_name").unwrap())),
        ("database_created_without_offset", Val::Text("2019-01-01T00:00:00".into())),
        ("database_file_guid", Val::Text("11111111-2222-3333-4444-555555555555".into())),
        ("database_file_create_lsn", Val::Null),
        ("database_guid", Val::Null),
        ("recovery_fork_guid", Val::Null),
    ]);
    columns.extend(crate::activity::reads::held::database_context::fixture::epoch_fields(true));
    NativeRow::of(&columns)
}

pub struct Call {
    pub sql: String,
    pub parameters: Vec<SqlParameter>,
    pub limit: usize,
}

pub struct FakeRead {
    pub replies: VecDeque<ReadResult<Vec<NativeRow>>>,
    pub calls: Vec<Call>,
    pub closed: u32,
    pub shutdown: SourceShutdown,
}

#[async_trait::async_trait]
impl SqlServerSession for FakeRead {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::test_support::engine()
    }
    async fn query(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        row_limit: usize,
    ) -> ReadResult<Vec<NativeRow>> {
        self.calls.push(Call { sql: sql.to_owned(), parameters, limit: row_limit });
        if let Some(everybody) = roster::fixture::answer(sql, self.replies.front()) {
            return Ok(everybody);
        }
        self.replies.pop_front().expect("unexpected native read")
    }
    fn queries(&self) -> u32 {
        self.calls.len() as u32
    }
    async fn close(&mut self) -> SourceShutdown {
        self.closed += 1;
        self.shutdown
    }
}

pub fn reader(replies: Vec<ReadResult<Vec<NativeRow>>>, identity: IdentityDetail) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        FakeRead { replies: replies.into(), calls: Vec::new(), closed: 0, shutdown: SourceShutdown::Quiescent },
        ReadOptions { budget: CollectionBudget::default(), identity },
        "fixture.invalid".into(),
        1433,
    )
}

pub fn replace(row: &NativeRow, values: &[(&str, Val)]) -> NativeRow {
    NativeRow::of(
        &row.columns()
            .map(|(name, value)| {
                (name, values.iter().find(|(key, _)| *key == name).map(|(_, value)| value).unwrap_or(value).clone())
            })
            .collect::<Vec<_>>(),
    )
}

pub fn healthy(id: i64) -> NativeRow {
    replace(
        &metadata(id),
        &[
            ("elapsed_ms", Val::Int(100)),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
        ],
    )
}

pub fn idle(id: i64) -> NativeRow {
    replace(
        &metadata(id),
        &[
            ("request_id", Val::Null),
            ("request_generation", Val::Null),
            ("no_current_request", Val::Int(1)),
            ("scope_basis", Val::Int(2)),
            ("command", Val::Null),
            ("state", Val::Text("sleeping".into())),
            ("elapsed_ms", Val::Null),
            ("request_cpu_ms", Val::Null),
            ("request_logical_reads", Val::Null),
            ("request_physical_reads", Val::Null),
            ("request_writes", Val::Null),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
            ("query_hash", Val::Null),
            ("sql_handle", Val::Null),
            ("statement_start", Val::Null),
            ("statement_end", Val::Null),
            ("request_database_id", Val::Null),
        ],
    )
}

pub fn baseline_reader(rows: Vec<NativeRow>) -> ActivityReader<FakeRead> {
    reader_of_moments(vec![rows])
}

/// The two statements of a poll can see different moments. Then the first of these answers is a roster of its own.
pub fn reader_of_moments(answers: Vec<Vec<NativeRow>>) -> ActivityReader<FakeRead> {
    let after = authority(&replace(&metadata(0), &[("observed_at", Val::Text("2020-01-01T06:00:01Z".into()))]));
    let before = authority(&replace(&metadata(0), &[("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))]));
    let answers = [vec![vec![before]], answers, vec![vec![after]]].concat();
    reader(answers.into_iter().map(Ok).collect(), IdentityDetail::AzureDatabase)
}

/// The census asks for more about a session than the other reads do.
pub fn with_session(row: &NativeRow, native_state: &str) -> NativeRow {
    let is_null = |name| matches!(row.get(name), Some(Val::Null));
    let of_request = |value| if is_null("request_id") { Val::Null } else { value };
    let opened_by_user = if is_null("transaction_id") { Val::Null } else { Val::Bool(true) };
    let mut columns = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    columns.extend([
        ("session_context_collected", Val::Int(1)),
        ("session_database_id", Val::Int(7)),
        ("session_database_name", Val::Text("shop".into())),
        ("native_session_state", Val::Text(native_state.into())),
        ("client_interface_name", Val::Text("owned driver library".into())),
        ("host_process_id", Val::Int(0)),
        ("client_version", Val::Null),
        ("session_elapsed_ms", Val::Int(123456)),
        ("request_transaction_id", of_request(Val::Int(123))),
        ("request_nest_level", of_request(Val::Int(0))),
        ("request_statement_handle", Val::Null),
        ("request_statement_context", Val::Null),
        ("request_plan_hash", Val::Null),
        ("request_plan_handle", Val::Null),
        ("request_reserved_pages", of_request(Val::Int(0))),
        ("transaction_opened_by_user", opened_by_user),
        ("transaction_log_bytes", Val::Null),
        ("request_connection_id", of_request(Val::Text("a8a44410-5033-4db1-9e90-79354ab31702".into()))),
    ]);
    NativeRow::of(&columns)
}

pub fn census_row(id: i64, request: Option<i64>, native_state: &str) -> NativeRow {
    if let Some(request) = request {
        return with_session(&replace(&metadata(id), &[("request_id", Val::Int(request))]), native_state);
    }
    let idle = replace(
        &metadata(id),
        &[
            ("request_id", Val::Null),
            ("request_database_id", Val::Null),
            ("request_generation", Val::Null),
            ("no_current_request", Val::Int(1)),
            ("scope_basis", Val::Int(3)),
            ("state", Val::Text("sleeping".into())),
            ("command", Val::Null),
            ("open_transaction_count", Val::Int(0)),
            ("transaction_id", Val::Null),
            ("transaction_start", Val::Null),
            ("elapsed_ms", Val::Null),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("blocking_session_id", Val::Null),
            ("query_hash", Val::Null),
            ("sql_handle", Val::Null),
            ("statement_start", Val::Null),
            ("statement_end", Val::Null),
        ],
    );
    with_session(&idle, native_state)
}
