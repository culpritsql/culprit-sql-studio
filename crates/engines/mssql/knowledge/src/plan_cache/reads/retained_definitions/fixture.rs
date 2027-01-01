use crate::activity::reads::held::current_request_work_fixture as work;
use crate::plan_cache::definitions::MssqlRetainedPlanDefinition;
use crate::plan_cache::reads::cache_entry_memory::fixture::AT;
use crate::plan_cache::reads::cached_statements::{self, fixture::with_role};
use crate::plan_cache::reads::relational_inputs::fixture::binding_row;
use crate::plan_cache::reads::retained_definitions::{DecodeStage, Layout, decode_original};
use crate::plan_capture::{DefinitionRead, PlanInputOrigin};
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::row::{NativeRow, Val, replace};
use culprit_model::{Error, Result};
use culprit_protocol::CollectionStop;
use serde_json::{Value, json};

pub fn original(
    row: &NativeRow,
    layout: &Layout,
    origin: Option<PlanInputOrigin<'_>>,
    engine: culprit_model::Engine,
) -> Result<DefinitionRead<MssqlRetainedPlanDefinition>> {
    let source_qualified = match &origin {
        Some(PlanInputOrigin::OriginalCapture { partition, .. }) => Some(partition.is_qualified()),
        Some(PlanInputOrigin::OriginalNative { read: Some(read) }) => Some(read.partition.is_qualified()),
        _ => None,
    };
    decode_original(row, layout, origin, engine).map_err(|failure| {
        crate::plan_cache::reads::retained_definitions::fixture::report(
            failure.stage,
            row,
            source_qualified,
            &failure.error,
        );
        failure.error
    })
}

pub fn report(stage: DecodeStage, row: &NativeRow, source_qualified: Option<bool>, error: &Error) {
    let stage = match stage {
        DecodeStage::Native => "native",
        DecodeStage::StatementPayload => "statement-payload",
        DecodeStage::PlanPayload => "plan-payload",
        DecodeStage::Definition => "definition",
    };
    eprintln!("owned retained decoder failure: {}", summary(stage, row, source_qualified, error));
}

pub fn summary(stage: &str, row: &NativeRow, source_qualified: Option<bool>, error: &Error) -> Value {
    let context = cached_statements::context(row).ok();
    let raw_text = crate::row::optional_text(row, "text_prefix").ok().flatten();
    let statement = context.as_ref().and_then(|context| {
        let body = cached_statements::native_statement_from_prefix(context, raw_text.as_deref());
        body.text().map(|text| text.encode_utf16().count() * 2)
    });
    let raw_plan = row.str("query_plan");
    let xml = raw_plan.as_deref().and_then(|xml| {
        culprit_mssql_portable::plan::xml::read(xml, |document| {
            let document = document.ok()?;
            let statements = document.descendants().filter(|node| node.is_element() && node.tag_name().name() == "StmtSimple");
            let matching = statements.clone().filter(|node| {
                node.attribute("QueryHash").zip(context.as_ref().and_then(|context| context.query_hash.as_deref()))
                    .is_some_and(|(native, expected)| native.eq_ignore_ascii_case(expected))
            }).take(2).collect::<Vec<_>>();
            Some(json!({
                "statements_capped_at_two": statements.take(2).count(),
                "hash_matching_statements_capped_at_two": matching.len(),
                "selected_statement_utf16_bytes": matching.first().and_then(|node| node.attribute("StatementText")).map(|text| text.encode_utf16().count() * 2),
                "selected_query_plans_capped_at_two": matching.first().map(|node| node.children().filter(|node| node.is_element() && node.tag_name().name() == "QueryPlan").take(2).count()),
                "has_variant": matching.first().is_some_and(|node| node.children().any(|node| node.is_element() && node.tag_name().name() == "QueryPlan" && node.attribute("QueryVariantID").is_some())),
            }))
        })
    });
    json!({
        "stage": stage,
        "error_code": error.code,
        "stop": CollectionStop::from_error(error),
        "context_valid": context.is_some(),
        "source_present": source_qualified.is_some(),
        "source_qualified": source_qualified.unwrap_or(false),
        "source_statement_utf16_bytes": context.as_ref().and_then(|value| value.source_text_bytes),
        "source_statement_complete": context.as_ref().map(|value| value.source_text_complete),
        "statement_start_utf16_bytes": context.as_ref().map(|value| value.identity.statement_start_bytes),
        "statement_end_utf16_bytes": context.as_ref().map(|value| value.identity.statement_end_bytes),
        "original_statement_utf16_bytes": statement,
        "raw_plan_utf16_bytes": raw_plan.as_ref().map(|value| value.encode_utf16().count() * 2),
        "native_plan_utf16_bytes": crate::row::optional_counter(row, "plan_bytes").ok().flatten(),
        "xml": xml,
    })
}

/// The plans of all statements, and then only the one that a request ran with. A poll saw this request at work.
pub fn recordings() -> Vec<Answers> {
    let all = crate::plan_cache::reads::cached_definitions::fixture::recorded();
    let current = work::cache(AT, 4);
    let of_a_customer = |text: &str| text.replace("private-current-request-secret", CUSTOMER_VALUE);
    let same = [
        "plan_handle",
        "sql_handle",
        "statement_start_offset",
        "statement_end_offset",
        "creation_time",
        "plan_generation_num",
        "database_id",
        "query_hash",
    ];
    let same = same.map(|column| (column, current.get(column).unwrap().clone()));
    let one = replace(&row(Some(&of_a_customer(work::SQL)), &of_a_customer(work::XML)), &same);
    let mut about_a_request = kept(with_role(&one, true));
    about_a_request.extend(work::running("READ_WRITE"));
    about_a_request.extend([
        (&["work_elapsed_ms"] as &[_], vec![work::point(AT)]),
        (&["sys.dm_exec_text_query_plan"], vec![work::text_only(&current)]),
        (&["sys.dm_exec_query_stats"], work::runs_in(&current)),
    ]);
    vec![kept(all), about_a_request]
}

/// A server that keeps the last plan of each statement, and this one is in its cache.
fn kept(statement: NativeRow) -> Answers {
    let module = binding_row(&cached_statements::context(&statement).unwrap());
    vec![
        (&["AS last_actual"], vec![feature(1, 1)]),
        (&["LAST_QUERY_PLAN_STATS"], vec![NativeRow::of(&[("value", Val::Int(1))])]),
        (&["@plans xml"], vec![module]),
        (&["sys.dm_exec_query_plan_stats(qs.plan_handle)"], vec![statement]),
    ]
}

pub fn tvp_row() -> NativeRow {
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
        &crate::plan_cache::reads::cached_definitions::fixture::row(),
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

pub fn row(sql: Option<&str>, xml: &str) -> NativeRow {
    replace(
        &crate::plan_cache::reads::cached_definitions::fixture::row(),
        &[
            ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
            ("statement_start_offset", Val::Int(0)),
            ("statement_end_offset", Val::Int(-1)),
            ("source_text_bytes", sql.map_or(Val::Null, |sql| Val::Int((sql.encode_utf16().count() * 2) as i64))),
            ("text_prefix", sql.map_or(Val::Null, |sql| Val::Text(sql.into()))),
            ("text_complete", Val::Int(i64::from(sql.is_some()))),
            ("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)),
            ("query_plan", Val::Text(xml.into())),
            ("execution_count", Val::Int(9_007_199_254_740_993)),
        ],
    )
}

pub fn feature(visible: i64, present: i64) -> NativeRow {
    NativeRow::of(&[
        ("metadata_visibility", Val::Int(visible)),
        ("last_actual", Val::Int(present)),
        ("live_xml", Val::Int(1)),
        ("profiles", Val::Int(1)),
    ])
}
