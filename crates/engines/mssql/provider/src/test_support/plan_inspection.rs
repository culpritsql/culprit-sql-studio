//! Native plan/definition row builders for Workspace-owned composition and binding tests.
use crate::{
    actual::retained,
    cached_definitions,
    resources::test_support::replace,
    retained_definitions,
    value::{Rec, Val},
};
use culprit_model::{DatabaseIdentity, NativeIdentity, Result, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql_knowledge::{
    ID,
    plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition},
    plan_capture::{DefinitionRead, PlanInputOrigin},
};
use culprit_protocol::{CollectionBudget, NativeReadContext, SourcePartition};

pub fn test_read_context(database: &str) -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(ID, database, "controlled-fixture.invalid", 1433, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("controlled-test"),
                native: NativeIdentity::new("instance"),
            }),
            epoch: Some("controlled-native-epoch".into()),
        },
        observed_from: "2026-11-14T12:00:00Z".into(),
        observed_until: "2026-11-14T12:00:01Z".into(),
        database_writable: None,
    }
}

pub fn cached_original_from_module_row(
    sql: &str,
    xml: &str,
    missing_module: bool,
    origin: Option<PlanInputOrigin<'_>>,
) -> Result<DefinitionRead<MssqlCachedDefinition>> {
    let mut row = cached_definitions::fixture::module_row(sql, xml);
    if missing_module {
        row = replace(&row, &[("module_object_id", Val::Null)]);
    }
    let limits = cached_definitions::Limits::from_budget(&CollectionBudget::default())?;
    cached_definitions::original(&row, &limits, origin, crate::conn::standalone_owner())
}

pub fn retained_original_from_module_row(
    sql: &str,
    xml: &str,
    origin: Option<PlanInputOrigin<'_>>,
) -> Result<DefinitionRead<MssqlRetainedPlanDefinition>> {
    let row = cached_definitions::fixture::module_row(sql, xml);
    let layout = retained_definitions::Layout {
        maximum_bytes: 32 * 1024,
        maximum_statement_bytes: 4096,
        database_setting: Some(true),
    };
    retained_definitions::original(&row, &layout, origin, crate::conn::standalone_owner())
}

fn joined_parameter_row(count: usize) -> Rec {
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
    cached_definitions::fixture::module_row(&sql, &xml)
}

pub fn retained_original_joined_parameter(
    count: usize,
    invalid_plan_bytes: bool,
    origin: Option<PlanInputOrigin<'_>>,
) -> Result<DefinitionRead<MssqlRetainedPlanDefinition>> {
    let mut row = joined_parameter_row(count);
    if invalid_plan_bytes {
        row = replace(&row, &[("plan_bytes", Val::Int(2))]);
    }
    let layout = retained_definitions::Layout {
        maximum_bytes: 128 * 1024,
        maximum_statement_bytes: retained::MAX_STATEMENT_BYTES,
        database_setting: Some(true),
    };
    retained_definitions::original(&row, &layout, origin, crate::conn::standalone_owner())
}

fn tvp_row() -> Rec {
    let statement = "SELECT id FROM @Rows WHERE id > 10";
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
        &cached_definitions::fixture::row(),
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

pub fn retained_original_tvp(
    max_statement_bytes: Option<usize>,
    origin: Option<PlanInputOrigin<'_>>,
) -> Result<DefinitionRead<MssqlRetainedPlanDefinition>> {
    let layout = retained_definitions::Layout {
        maximum_bytes: 4096,
        maximum_statement_bytes: max_statement_bytes.unwrap_or(retained::MAX_STATEMENT_BYTES),
        database_setting: Some(true),
    };
    retained_definitions::original(&tvp_row(), &layout, origin, crate::conn::standalone_owner())
}

pub fn retained_original_prefix(
    origin: Option<PlanInputOrigin<'_>>,
) -> Result<DefinitionRead<MssqlRetainedPlanDefinition>> {
    let prefix = "CREATE PROC dbo.p @p int AS ";
    let statement = "SELECT @p AS native_payload_length";
    let selected = format!("{prefix}{statement}");
    let full = format!("{selected}; SELECT 99 AS later_statement");
    let xml = format!(
        r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementText="{selected}" QueryHash="0x0123456789ABCDEF" StatementType="SELECT"><QueryPlan><ParameterList><ColumnReference Column="@p" ParameterDataType="int" ParameterCompiledValue="(1)"/></ParameterList><RelOp NodeId="0" PhysicalOp="Compute Scalar"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1" ActualExecutions="1"/></RunTimeInformation></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    );
    let row = replace(
        &cached_definitions::fixture::row(),
        &[
            ("statement_start_offset", Val::Int((prefix.encode_utf16().count() * 2) as i64)),
            ("statement_end_offset", Val::Int((selected.encode_utf16().count() * 2 - 2) as i64)),
            ("source_text_bytes", Val::Int((full.encode_utf16().count() * 2) as i64)),
            ("text_prefix", Val::Text(full)),
            ("text_complete", Val::Int(1)),
            ("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)),
            ("query_plan", Val::Text(xml)),
        ],
    );
    let layout = retained_definitions::Layout {
        maximum_bytes: 128 * 1024,
        maximum_statement_bytes: retained::MAX_STATEMENT_BYTES,
        database_setting: Some(true),
    };
    retained_definitions::original(&row, &layout, origin, crate::conn::standalone_owner())
}

pub fn retained_original_parameter_row(
    sql: Option<&str>,
    xml: &str,
    start_offset: i64,
    end_offset: i64,
    origin: Option<PlanInputOrigin<'_>>,
) -> Result<DefinitionRead<MssqlRetainedPlanDefinition>> {
    let row = replace(
        &cached_definitions::fixture::row(),
        &[
            ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
            ("statement_start_offset", Val::Int(start_offset)),
            ("statement_end_offset", Val::Int(end_offset)),
            ("source_text_bytes", sql.map_or(Val::Null, |sql| Val::Int((sql.encode_utf16().count() * 2) as i64))),
            ("text_prefix", sql.map_or(Val::Null, |sql| Val::Text(sql.into()))),
            ("text_complete", Val::Int(i64::from(sql.is_some()))),
            ("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)),
            ("query_plan", Val::Text(xml.into())),
            ("execution_count", Val::Int(9_007_199_254_740_993)),
        ],
    );
    let layout = retained_definitions::Layout {
        maximum_bytes: 128 * 1024,
        maximum_statement_bytes: retained::MAX_STATEMENT_BYTES,
        database_setting: Some(true),
    };
    retained_definitions::original(&row, &layout, origin, crate::conn::standalone_owner())
}
