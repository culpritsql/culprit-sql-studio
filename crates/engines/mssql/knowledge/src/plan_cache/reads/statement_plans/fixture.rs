//! A statement in its first run, which is the case that the counters of the cache don't have.
use super::{Runs, decode, finished_runs};
use crate::activity::reads::held::current_request_work_fixture::running_for_long;
use crate::plan_cache::{
    definitions::MssqlStatementPlan,
    reads::{cached_definitions::Limits, cached_statements::fixture::with_role},
    runtime::CachedStatementLocator,
};
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::row::{NativeRow, Val, hex};

pub const SQL: &str = "SELECT id FROM dbo.items WHERE secret='private-value' ORDER BY id";
/// The sort asked for memory, and the scan below it didn't.
pub const PLAN: &str = r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM dbo.items WHERE secret='private-value' ORDER BY id" StatementType="SELECT"><QueryPlan DegreeOfParallelism="0"><MemoryGrantInfo SerialRequiredMemory="512" SerialDesiredMemory="4096" /><RelOp NodeId="0" PhysicalOp="Sort" LogicalOp="Sort" EstimateRows="120000" AvgRowSize="411"><MemoryFractions Input="1" Output="1" /><Sort Distinct="0"><RelOp NodeId="1" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="120000" AvgRowSize="411"><TableScan><Object Database="[app]" Schema="[dbo]" Table="[items]" /><Predicate><ScalarOperator ScalarString="[app].[dbo].[items].[secret]='private-value'"><Const ConstValue="'private-value'" /></ScalarOperator></Predicate></TableScan></RelOp></Sort></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

pub fn row(place: i64) -> NativeRow {
    with_texts(place, SQL, PLAN)
}

fn with_texts(place: i64, sql: &str, plan: &str) -> NativeRow {
    let utf16_bytes = |text: &str| Val::Int(text.encode_utf16().count() as i64 * 2);
    NativeRow::of(&[
        ("place", Val::Int(place)),
        ("database_id", Val::Int(7)),
        ("encrypted", Val::Bool(false)),
        ("text_changing", Val::Int(0)),
        ("plan_changing", Val::Int(0)),
        ("statement_bytes", utf16_bytes(sql)),
        ("statement_text", Val::Text(sql.into())),
        ("plan_bytes", utf16_bytes(plan)),
        ("query_plan", Val::Text(plan.into())),
    ])
}

/// What the server still counts of three runs of the statement at this place.
pub fn ran(place: i64) -> NativeRow {
    NativeRow::of(&[
        ("ran_at_place", Val::Int(place)),
        ("runs", Val::Int(3)),
        ("most_reserved_kb", Val::Int(4_096)),
        ("most_used_kb", Val::Int(512)),
        ("last_began", Val::Text("2020-01-01T05:50:00.4866667".into())),
        ("last_elapsed_us", Val::Int(99_526_000)),
        ("last_cpu_us", Val::Null),
        ("last_logical_reads", Val::Null),
        ("last_reads", Val::Null),
        ("last_rows", Val::Null),
    ])
}

pub fn runs(rows: &[NativeRow]) -> Runs {
    Ok(rows.iter().map(|row| finished_runs(row, rows.len()).expect("a valid row")).collect())
}

/// The statement of a request that a poll saw at work: in its first run, and after three others.
pub fn recordings() -> Vec<Answers> {
    let of_a_customer = |text: &str| text.replace("private-value", CUSTOMER_VALUE);
    let found = with_role(&with_texts(0, &of_a_customer(SQL), &of_a_customer(PLAN)), true);
    let recorded = |finished| {
        let mut answers = running_for_long("READ_WRITE");
        answers.push((&["asked.ordinal AS ran_at_place"], finished));
        answers.push((&["b.ordinal AS place"], vec![found.clone()]));
        answers
    };
    [vec![], vec![ran(0)]].map(recorded).into()
}

pub fn locator() -> CachedStatementLocator {
    CachedStatementLocator {
        database_id: 7,
        plan_handle: hex(&[1; 32]).into(),
        sql_handle: hex(&[2; 32]).into(),
        statement_start_bytes: 0,
        statement_end_bytes: -1,
    }
}

pub fn plan() -> MssqlStatementPlan {
    let limits = Limits { sql: 64 * 1024, plan: 64 * 1024 };
    decode(&row(0), &[locator()], &limits, crate::test_support::engine(), &runs(&[])).expect("a valid row")
}
