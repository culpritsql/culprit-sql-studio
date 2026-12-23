use crate::row::{NativeRow, Val, replace};

pub const SELECTED_SQL: &str = "SELECT id FROM dbo.items WHERE secret='private-profile-literal'";

pub const XML: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM dbo.items WHERE secret='private-profile-literal'" QueryHash="0x0123456789ABCDEF" QueryPlanHash="0x0123456789ABCDEF"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="true" EstimateRows="100" EstimatedTotalSubtreeCost="1"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="999" ActualExecutions="1" ActualCPUms="987" /></RunTimeInformation><TableScan><Object Database="[shop]" Schema="[dbo]" Table="[items]"/><Predicate><ScalarOperator ScalarString="[secret]='private-profile-literal'"/></Predicate></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

pub fn cache(at: &str, generation: i64) -> NativeRow {
    let row = replace(
        &crate::activity::reads::held::current_request_work_fixture::cache(at, generation),
        &[
            ("plan", Val::Text(XML.into())),
            ("plan_bytes", Val::Int((XML.encode_utf16().count() * 2) as i64)),
            ("statement", Val::Text(SELECTED_SQL.into())),
            ("statement_bytes", Val::Int((SELECTED_SQL.encode_utf16().count() * 2) as i64)),
            ("text_prefix", Val::Text(SELECTED_SQL.into())),
            ("source_text_bytes", Val::Int((SELECTED_SQL.encode_utf16().count() * 2) as i64)),
        ],
    );
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([("module_database_id", Val::Null), ("module_object_id", Val::Null), ("module_number", Val::Null)]);
    NativeRow::of(&fields)
}

pub fn guard() -> NativeRow {
    let row = crate::activity::reads::held::current_request_work_fixture::point("2020-01-01T06:00:00.5Z");
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("row_kind", Val::Text("guard".into())),
        ("profiles_observed_from", Val::Text("2020-01-01T06:00:00.3Z".into())),
        ("session_established", Val::Bool(true)),
        ("request_count", Val::Int(1)),
        ("selected_database_id", Val::Int(7)),
        ("selected_database_name", Val::Text("shop".into())),
        ("reader_session_id", Val::Int(90)),
        ("reader_session_generation", Val::Text("2020-01-01T03:00:00.0030000".into())),
        ("database_updateability", Val::Text("READ_WRITE".into())),
        ("request_page_server_read_capability", Val::Int(2)),
    ]);
    NativeRow::of(&fields)
}
