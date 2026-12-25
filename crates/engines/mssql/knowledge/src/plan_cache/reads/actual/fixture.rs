use crate::plan_cache::reads::actual::retained;
use culprit_model::Counter;

pub fn retained_row() -> retained::RetainedPlan {
    let xml = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM @Rows" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100" EstimatedTotalSubtreeCost="1"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10000" ActualExecutions="1" /></RunTimeInformation><TableScan><Object Table="[@Rows]" /></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    retained::RetainedPlan {
        context:
            crate::plan_cache::reads::cached_statements::context(&crate::plan_cache::reads::grants::fixture::row())
                .unwrap(),
        query: None,
        native_plan: None,
        statement: crate::query_store::reads::payload::Payload::Unavailable(
            culprit_model::plan::PayloadUnavailable::NotCollected,
        ),
        statement_utf16_bytes: None,
        module_parameters: None,
        current_type_schema: None,
        source_utf16_bytes: Some(xml.encode_utf16().count() * 2),
        payload: crate::query_store::reads::payload::Payload::Text(xml.into()),
        executions: Counter::new(9_007_199_254_740_993),
        last_start_without_offset: Some("2020-01-01T10:01:00.0070000".into()),
        last_start_at: Some(culprit_model::UtcInstant::parse("2020-01-01T08:01:00Z").unwrap()),
    }
}
