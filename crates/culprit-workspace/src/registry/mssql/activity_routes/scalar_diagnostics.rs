//! Structural scalar-plan diagnostics over retained definitions bound through the installed `MssqlBinding`.

use crate::registry::mssql::MssqlBinding;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_mssql::plan_cache::definitions::MssqlRetainedPlanDefinition;
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::{
    CacheRead,
    native_test_support::scripted::{StreamScript, cache as native, replace},
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use culprit_read::ReadBatch;
use {
    crate::{
        TelemetryProvider, TelemetryRequest,
        registry::mssql::assertions::scalar_plan_diagnostics::{MAX_DIAGNOSTIC_BYTES, describe},
    },
    culprit_core::telemetry::*,
};

fn tvp_row(xml: &str, query_hash: &str) -> NativeRow {
    let statement = "SELECT id FROM @Rows WHERE id > 10";
    let header = format!("CREATE PROC dbo.consume @Rows dbo.RowsType READONLY AS {statement}");
    let start = header.find("SELECT").unwrap();
    replace(
        &native::frame(CacheRead::RetainedPlans, None),
        &[
            ("query_hash", Val::Text(query_hash.into())),
            ("statement_start_offset", Val::Int((header[..start].encode_utf16().count() * 2) as i64)),
            ("statement_end_offset", Val::Int(-1)),
            ("source_text_bytes", Val::Int((header.encode_utf16().count() * 2) as i64)),
            ("text_prefix", Val::Text(header)),
            ("text_complete", Val::Int(1)),
            ("module_database_id", Val::Int(5)),
            ("module_object_id", Val::Int(1001)),
            ("module_number", Val::Int(1)),
            ("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)),
            ("query_plan", Val::Text(xml.into())),
        ],
    )
}

fn base_tvp_xml() -> &'static str {
    r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM @Rows WHERE id > 10" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan>
        <RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="0" EstimateRows="100" EstimatedRowsRead="100" EstimatedTotalSubtreeCost="1">
        <RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1000" ActualRowsRead="10000" ActualExecutions="1" ActualEndOfScans="1" /></RunTimeInformation>
        <TableScan><Object Table="[@Rows]" /><Predicate><ScalarOperator ScalarString="[@Rows].[id]&gt;(10)" /></Predicate></TableScan>
        </RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
}

async fn bind_retained_row(row: NativeRow) -> (CollectionDescription, MssqlRetainedPlanDefinition) {
    let binding = native::binding_row(row.clone());
    let replies = vec![
        Ok(vec![native::grant_platform()]),
        Ok(vec![native::grant_authority("2020-01-01T06:02:00Z")]),
        Ok(vec![native::pressure()]),
        Ok(vec![native::feature(1, 1)]),
        Ok(vec![NativeRow::of(&[("value", Val::Int(1))])]),
        Ok(vec![native::pressure()]),
        Ok(vec![binding]),
        Ok(vec![native::grant_authority("2020-01-01T06:02:01Z")]),
    ];
    let script = StreamScript {
        replies,
        batches: vec![Ok(ReadBatch { rows: vec![native::with_role(&row, true)], complete: true })],
        ..Default::default()
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::RetainedPlans),
        budget: CollectionBudget::default(),
    };
    let (provider, trace) = script.provider("fixture.invalid", 1433).unwrap();
    let mut source = MssqlBinding(provider).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let description = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
    else {
        panic!("retained plan page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(trace.stream_count(), 1);
    let TelemetryRecord::ObjectDefinition(definition) = &records[0] else { panic!("object definition") };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlRetainedPlan(retained),
    )) = &definition.fact
    else {
        panic!("retained MSSQL plan")
    };
    let retained = (**retained).clone();
    let completed = description.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    (completed, retained)
}

#[tokio::test]
async fn selected_original_diagnostics_keep_structural_states_without_values_sql_xml_or_names() {
    let xml = base_tvp_xml().replace(
        "</QueryPlan>",
        r#"<ParameterList><ColumnReference Column="@private_parameter_name_canary" ParameterDataType="nvarchar(64)" ParameterCompiledValue="N'private-compiled-canary'" ParameterRuntimeValue="N'private-runtime-canary'"/></ParameterList></QueryPlan>"#,
    );
    let (source, definition) = bind_retained_row(tvp_row(&xml, "0x0123456789ABCDEF")).await;
    let diagnostic = describe(&source, &definition);
    assert_eq!(diagnostic["source_supports_parameter_proof"], true);
    assert_eq!(diagnostic["original_plan_available"], true);
    assert_eq!(diagnostic["redacted_payload_structure"]["parameter_list_count_capped_at_two"], 1);
    let encoded = serde_json::to_string(&diagnostic).unwrap();
    assert!(encoded.len() <= MAX_DIAGNOSTIC_BYTES);
    for secret in [
        "private-compiled-canary",
        "private-runtime-canary",
        "@private_parameter_name_canary",
        "SELECT id FROM",
        "<ShowPlanXML",
    ] {
        assert!(!encoded.contains(secret));
    }
}

#[tokio::test]
async fn diagnostics_distinguish_missing_parameter_list_unmatched_native_hash_and_unavailable_payload() {
    let (source, definition) = bind_retained_row(tvp_row(base_tvp_xml(), "0x0123456789ABCDEF")).await;
    let diagnostic = describe(&source, &definition);
    assert_eq!(diagnostic["redacted_payload_structure"]["native_selection_succeeded"], true);
    assert_eq!(diagnostic["redacted_payload_structure"]["parameter_list_count_capped_at_two"], 0);

    let (different_source, different) = bind_retained_row(tvp_row(base_tvp_xml(), "0xFEDCBA9876543210")).await;
    let diagnostic = describe(&different_source, &different);
    assert_eq!(diagnostic["redacted_payload_structure"]["native_selection_succeeded"], false);
    assert_eq!(diagnostic["redacted_payload_structure"]["matching_statement_count_capped_at_two"], 0);

    let mut missing = definition;
    missing.relational_input_proof = None;
    missing.parameter_context_proof = None;
    missing.batch_plan.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SourceUnavailable };
    missing.batch_plan.native_sha256 = None;
    assert!(missing.is_valid());
    let diagnostic = describe(&source, &missing);
    assert_eq!(diagnostic["original_plan_available"], false);
    assert_eq!(diagnostic["redacted_payload_structure"]["payload_available"], false);
}

#[tokio::test]
async fn root_only_showplan_without_query_plan_does_not_become_parameter_proof() {
    let xml = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementType="SELECT" StatementText="SELECT id FROM @Rows" QueryHash="0x0123456789ABCDEF"/></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let (source, definition) = bind_retained_row(tvp_row(xml, "0x0123456789ABCDEF")).await;
    assert!(definition.parameter_context_proof.is_none());
    let diagnostic = describe(&source, &definition);
    assert_eq!(diagnostic["original_plan_available"], true);
    assert_eq!(diagnostic["redacted_payload_structure"]["candidate_statement_count_capped_at_two"], 0);
    assert_eq!(diagnostic["redacted_payload_structure"]["relop_count_capped_at_two"], 0);
    assert_eq!(diagnostic["redacted_payload_structure"]["has_runtime_information"], false);
    assert_eq!(diagnostic["parsed_parameter_context_present"], false);
}
