//! A statement in its first run, which is the case that the counters of the cache don't have.
use super::decode;
use crate::plan_cache::{
    definitions::MssqlStatementPlan, reads::cached_definitions::Limits, runtime::CachedStatementLocator,
};
use crate::row::{NativeRow, Val, hex};

pub const SQL: &str = "SELECT id FROM dbo.items WHERE secret='private-value' ORDER BY id";
/// The sort asked for memory, and the scan below it didn't.
pub const PLAN: &str = r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM dbo.items WHERE secret='private-value' ORDER BY id" StatementType="SELECT"><QueryPlan DegreeOfParallelism="0"><MemoryGrantInfo SerialRequiredMemory="512" SerialDesiredMemory="4096" /><RelOp NodeId="0" PhysicalOp="Sort" LogicalOp="Sort" EstimateRows="120000" AvgRowSize="411"><MemoryFractions Input="1" Output="1" /><Sort Distinct="0"><RelOp NodeId="1" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="120000" AvgRowSize="411"><TableScan><Object Database="[app]" Schema="[dbo]" Table="[items]" /><Predicate><ScalarOperator ScalarString="[app].[dbo].[items].[secret]='private-value'"><Const ConstValue="'private-value'" /></ScalarOperator></Predicate></TableScan></RelOp></Sort></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

pub fn row(place: i64) -> NativeRow {
    let utf16_bytes = |text: &str| Val::Int(text.encode_utf16().count() as i64 * 2);
    NativeRow::of(&[
        ("place", Val::Int(place)),
        ("database_id", Val::Int(7)),
        ("runs", Val::Null),
        ("most_reserved_kb", Val::Null),
        ("most_used_kb", Val::Null),
        ("last_began", Val::Null),
        ("last_elapsed_us", Val::Null),
        ("last_cpu_us", Val::Null),
        ("last_logical_reads", Val::Null),
        ("last_reads", Val::Null),
        ("last_rows", Val::Null),
        ("encrypted", Val::Bool(false)),
        ("text_changing", Val::Int(0)),
        ("plan_changing", Val::Int(0)),
        ("statement_bytes", utf16_bytes(SQL)),
        ("statement_text", Val::Text(SQL.into())),
        ("plan_bytes", utf16_bytes(PLAN)),
        ("query_plan", Val::Text(PLAN.into())),
    ])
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
    decode(&row(0), &[locator()], &limits, crate::test_support::engine()).expect("a valid row")
}
