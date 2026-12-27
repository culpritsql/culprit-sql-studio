use crate::request_work::progress::reads::{present, read};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::Result;

pub const XML: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM orders" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100" EstimatedTotalSubtreeCost="1"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10" ActualExecutions="1" /></RunTimeInformation><TableScan><Object Table="[orders]"/></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

pub fn layout(live: bool, profiles: bool) -> NativeRow {
    NativeRow::of(&[
        ("metadata_visibility", Val::Int(1)),
        ("last_actual", Val::Int(1)),
        ("live_xml", Val::Int(i64::from(live))),
        ("profiles", Val::Int(i64::from(profiles))),
    ])
}

pub fn request() -> NativeRow {
    NativeRow::of(&[
        ("request_count", Val::Int(1)),
        ("session_established", Val::Bool(true)),
        ("ordinal", Val::Int(0)),
        ("observed_at", Val::Text("2020-01-01T12:00:00Z".into())),
        ("checked_session_id", Val::Int(42)),
        ("checked_session_generation", Val::Text("2020-01-01T10:00:00.000".into())),
        ("checked_request_id", Val::Int(0)),
        ("checked_request_generation", Val::Text("2020-01-01T11:00:00.000".into())),
        ("checked_sql_handle", Val::Text("AB".repeat(64))),
        ("checked_begin", Val::Int(0)),
        ("checked_end", Val::Int(-1)),
        ("checked_database_id", Val::Int(7)),
        ("checked_wait_type", Val::Null),
        ("checked_wait_resource", Val::Null),
        ("checked_plan_handle", Val::Text("CD".repeat(64))),
        ("checked_query_hash", Val::Text("0123456789ABCDEF".into())),
        ("checked_plan_hash", Val::Text("EF".repeat(8))),
        ("selected_database_id", Val::Int(7)),
        ("selected_database_name", Val::Text("app".into())),
        ("reader_session_id", Val::Int(90)),
        ("reader_session_generation", Val::Text("2020-01-01T09:00:00.000".into())),
        ("database_updateability", Val::Text("READ_WRITE".into())),
        ("status", Val::Text("running".into())),
        ("command", Val::Text("SELECT".into())),
        ("wait_type", Val::Null),
        ("wait_time", Val::Int(0)),
        ("elapsed_ms", Val::Int(500)),
        ("cpu_ms", Val::Int(20)),
        ("logical_reads", Val::Int(100)),
        ("percent_complete", Val::Float(0.0)),
        ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
        ("statement_text", Val::Text("SELECT id FROM orders".into())),
        ("live_plan", Val::Text(XML.into())),
        ("cached_plan", Val::Text(XML.into())),
        ("being_changed", Val::Bool(false)),
    ])
}

pub fn guard(changes: &[(&str, Val)]) -> NativeRow {
    let row = request();
    let mut values = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    values.push(("row_kind", Val::Text("guard".into())));
    let row = replace(&NativeRow::of(&values), &[("observed_at", Val::Text("2020-01-01T12:00:00.500Z".into()))]);
    replace(&row, changes)
}

pub fn profile(node: i64) -> NativeRow {
    NativeRow::of(&[
        ("row_kind", Val::Text("profile".into())),
        ("node_id", Val::Int(node)),
        ("row_count", Val::Int(10)),
        ("estimate_row_count", Val::Int(100)),
        ("elapsed_ms", Val::Int(500)),
        ("cpu_ms", Val::Int(20)),
        ("logical_reads", Val::Int(100)),
        ("end_of_scans", Val::Int(0)),
        ("replays", Val::Int(0)),
        ("closed", Val::Int(0)),
    ])
}

pub async fn observe(reader: &mut FakeRead) -> Result<crate::request_work::progress::MssqlProgress> {
    present("42", read(reader, 42).await?)
}
