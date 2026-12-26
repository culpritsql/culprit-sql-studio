use super::{bind_retained_row, insights_for, retained_base_row};
use culprit_core::{analysis::mssql_plan_capture::parse_retained_definition, telemetry::*};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{plan::facts::RelationalInputKind, t};
use culprit_mssql::plan_cache::definitions::MAX_MSSQL_RELATIONAL_INPUT_BINDINGS;
use culprit_mssql::plan_cache::definitions::scope::{
    retained_relational_inputs_match, source_supports_parameter_context,
};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{cache as native, replace};
use culprit_protocol::CollectionBudget;

fn joined_parameter_row(count: usize) -> NativeRow {
    let mut sql = "SELECT p0.id FROM @Rows p0".to_owned();
    for at in 1..count {
        sql.push_str(&format!(" CROSS JOIN @Rows p{at}"));
    }
    let mut operators = (0..count)
        .map(|at| {
            let id = u32::MAX - u32::try_from(at).unwrap();
            format!(
                r#"<RelOp NodeId="{id}" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="1" EstimatedTotalSubtreeCost="1"><TableScan><Object Table="[@Rows]" Alias="[p{at}]" /></TableScan></RelOp>"#
            )
        })
        .collect::<Vec<_>>();
    let mut join_id = 0;
    while operators.len() > 1 {
        operators = operators
            .chunks(2)
            .map(|children| {
                if children.len() == 1 {
                    return children[0].clone();
                }
                let id = join_id;
                join_id += 1;
                format!(
                    r#"<RelOp NodeId="{id}" PhysicalOp="Nested Loops" LogicalOp="Inner Join" EstimateRows="1" EstimatedTotalSubtreeCost="1"><NestedLoops>{}{}</NestedLoops></RelOp>"#,
                    children[0], children[1]
                )
            })
            .collect();
    }
    let xml = format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="{sql}" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan>{}</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#,
        operators.pop().unwrap()
    );
    native::module_row(&sql, &xml)
}

fn tvp_row() -> NativeRow {
    tvp_row_with_statement("SELECT id FROM @Rows WHERE id > 10")
}

fn tvp_row_with_statement(statement: &str) -> NativeRow {
    let header = format!("CREATE PROC dbo.consume @Rows dbo.RowsType READONLY AS {statement}");
    let start = header.find("SELECT").unwrap();
    let xml = format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="{statement}" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan>
        <RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="0" EstimateRows="100" EstimatedRowsRead="100" EstimatedTotalSubtreeCost="1">
        <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1000" ActualRowsRead="10000" ActualExecutions="1" ActualEndOfScans="1" /></RunTimeInformation>
        <TableScan><Object Table="[@Rows]" /><Predicate><ScalarOperator ScalarString="[@Rows].[id]&gt;(10)" /></Predicate></TableScan>
        </RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    );
    replace(
        &retained_base_row(),
        &[
            ("statement_start_offset", Val::Int((header[..start].encode_utf16().count() * 2) as i64)),
            ("statement_end_offset", Val::Int(-1)),
            ("source_text_bytes", Val::Int((header.encode_utf16().count() * 2) as i64)),
            ("text_prefix", Val::Text(header)),
            ("text_complete", Val::Int(1)),
            ("module_database_id", Val::Int(5)),
            ("module_object_id", Val::Int(1001)),
            ("module_number", Val::Int(1)),
            ("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)),
            ("query_plan", Val::Text(xml)),
        ],
    )
}

fn prefix_row() -> NativeRow {
    let prefix = "CREATE PROC dbo.p @p int AS ";
    let statement = "SELECT @p AS native_payload_length";
    let selected = format!("{prefix}{statement}");
    let full = format!("{selected}; SELECT 99 AS later_statement");
    let xml = format!(
        r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementText="{selected}" QueryHash="0x0123456789ABCDEF" StatementType="SELECT"><QueryPlan><ParameterList><ColumnReference Column="@p" ParameterDataType="int" ParameterCompiledValue="(1)"/></ParameterList><RelOp NodeId="0" PhysicalOp="Compute Scalar"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1" ActualExecutions="1"/></RunTimeInformation></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    );
    replace(
        &retained_base_row(),
        &[
            ("statement_start_offset", Val::Int((prefix.encode_utf16().count() * 2) as i64)),
            ("statement_end_offset", Val::Int((selected.encode_utf16().count() * 2 - 2) as i64)),
            ("source_text_bytes", Val::Int((full.encode_utf16().count() * 2) as i64)),
            ("text_prefix", Val::Text(full)),
            ("text_complete", Val::Int(1)),
            ("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)),
            ("query_plan", Val::Text(xml)),
        ],
    )
}

#[tokio::test]
async fn oversized_optional_native_binding_rosters_keep_retained_sql_plan_and_statement_counters() {
    for count in [MAX_MSSQL_RELATIONAL_INPUT_BINDINGS, MAX_MSSQL_RELATIONAL_INPUT_BINDINGS + 1] {
        let row = joined_parameter_row(count);
        let (source, definition) = bind_retained_row(row.clone(), CollectionBudget::default()).await.unwrap();
        assert!(definition.statement.payload.is_available());
        assert!(definition.batch_plan.payload.is_available());
        assert!(definition.module_parameters.is_some());
        assert!(definition.statement_executions.is_some());
        if count == MAX_MSSQL_RELATIONAL_INPUT_BINDINGS {
            let proof = definition.relational_input_proof.as_ref().expect("the largest supported native roster");
            assert_eq!(proof.bindings.len(), count);
            assert_eq!(serde_json::to_vec(proof).unwrap().len(), 6_962);
            assert!(retained_relational_inputs_match(proof, &source, &definition));
        } else {
            assert!(definition.relational_input_proof.is_none(), "unavailable proof must not discard native bodies");
        }
        let invalid = replace(&row, &[("plan_bytes", Val::Int(2))]);
        assert!(bind_retained_row(invalid, CollectionBudget::default()).await.is_err());
    }
}

#[tokio::test]
async fn same_read_original_module_and_selected_statement_reach_actual_tvp_analysis_without_borrowing_other_definitions()
 {
    let (source, bound) = bind_retained_row(tvp_row(), CollectionBudget::default()).await.unwrap();
    assert!(bound.statement.payload.is_available());
    assert!(bound.module_parameters.is_some());
    let plan = parse_retained_definition(&bound, &source).unwrap();
    assert_eq!(plan.root.facts().relational_input.unwrap().qualified_kind(), RelationalInputKind::TableValuedParameter);
    assert_eq!(plan.root.act_rows, Some(1000.0));
    assert_eq!(plan.root.facts().access_rows.unwrap().actual_total, Some(10000.0));
    assert!(plan.root.facts().scan_completion.as_ref().unwrap().is_single_completed_serial_scan());
    let insight = insights_for(&plan).into_iter().find(|insight| insight.rule.as_str() == "misestimate").unwrap();
    assert!(insight.detail.contains(&t!(
        "insight.relational_input.completed_input_counts",
        estimated = "100",
        actual = "10K"
    )));
    assert!(insight.fix_sql.is_none());

    let mut definition = bound;
    definition.relational_input_proof = None;
    let unproved = parse_retained_definition(&definition, &source).unwrap();
    assert_eq!(
        unproved.root.facts().relational_input.unwrap().qualified_kind(),
        RelationalInputKind::TableValuedParameter
    );
    for field in ["module", "statement", "scope"] {
        let mut missing = definition.clone();
        match field {
            "module" => missing.module_parameters = None,
            "statement" => {
                missing.statement.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
            }
            "scope" => missing.module_parameters.as_mut().unwrap().database_id += 1,
            _ => unreachable!(),
        }
        if field == "scope" {
            assert!(parse_retained_definition(&missing, &source).is_err());
        } else {
            let unknown = parse_retained_definition(&missing, &source).unwrap();
            assert_eq!(unknown.root.facts().relational_input.unwrap().qualified_kind(), RelationalInputKind::Unknown);
            assert_eq!(unknown.root.act_rows, Some(1000.0));
        }
    }
}

#[tokio::test]
async fn oversized_statement_retention_parses_retained_plan_with_unknown_relational_input() {
    let budget = CollectionBudget { max_sql_bytes: 1024, ..CollectionBudget::default() };
    let statement = format!("SELECT id FROM @Rows WHERE id > 10 /* {} */", "x".repeat(1024));
    let (source, record) = bind_retained_row(tvp_row_with_statement(&statement), budget).await.unwrap();
    assert!(matches!(
        record.statement.payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
    ));
    assert!(record.batch_plan.payload.is_available());
    let plan = parse_retained_definition(&record, &source).unwrap();
    assert_eq!(plan.root.facts().relational_input.unwrap().qualified_kind(), RelationalInputKind::Unknown);
}

#[tokio::test]
async fn a_plan_prefix_shorter_than_the_original_source_withholds_optional_proof_without_invalidating_the_row() {
    let (source, definition) = bind_retained_row(prefix_row(), CollectionBudget::default()).await.unwrap();
    assert!(source_supports_parameter_context(&source));
    assert!(definition.is_valid());
    assert!(definition.statement.payload.is_available());
    assert!(definition.batch_plan.payload.is_available());
    assert!(definition.parameter_context_proof.is_none());
    let record = ObjectDefinitionRecord::new(
        "retained-plan".into(),
        ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlRetainedPlan(Box::new(definition)),
        )),
    )
    .unwrap();
    assert!(record.is_valid());
}
