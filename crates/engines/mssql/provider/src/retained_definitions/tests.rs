use super::*;
use crate::{
    read::ReadError,
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_model::plan::PayloadUnavailable;

mod parameters;

// Temporary cross-builder shim still called by `relational_inputs::native_tests::scalar::retained::diagnostics`.
pub(crate) fn decode(
    row: &Rec,
    layout: &Layout,
    source: Option<&culprit_core::telemetry::CollectionDescription>,
) -> Result<MssqlRetainedPlanDefinition> {
    let read = original(
        row,
        layout,
        source.and_then(culprit_core::facts::mssql::cache_input_origin),
        crate::conn::standalone_owner(),
    )?;
    culprit_core::facts::mssql::bind_retained_definition(read, source)
}

fn decode_native(row: &Rec, layout: &Layout) -> Result<MssqlRetainedPlanDefinition> {
    original(row, layout, None, crate::conn::standalone_owner()).map(|read| read.definition)
}

pub(crate) use super::fixture::feature;

#[tokio::test]
async fn unsupported_hidden_and_failed_feature_reads_cannot_masquerade_as_an_empty_plan_cache() {
    let mut absent = FakeRead::new(vec![Ok(vec![feature(1, 0)])]);
    assert!(layout(&mut absent, &CollectionBudget::default()).await.unwrap().is_none());
    assert_eq!(absent.calls.len(), 1);
    let mut hidden = FakeRead::new(vec![Ok(vec![feature(0, 0)])]);
    assert!(layout(&mut hidden, &CollectionBudget::default()).await.is_err());
    assert_eq!(hidden.calls.len(), 1);
    let mut failed = FakeRead::new(vec![Ok(vec![feature(1, 1)]), Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    assert!(layout(&mut failed, &CollectionBudget::default()).await.is_err());
    assert_eq!(failed.calls.len(), 2);
}

#[test]
fn retained_exports_share_native_decoding_and_do_not_claim_a_batch_execution_count_or_utc_clock() {
    let layout = Layout {
        maximum_bytes: 4096,
        maximum_statement_bytes: retained::MAX_STATEMENT_BYTES,
        database_setting: Some(false),
    };
    let row =
        replace(&crate::cached_definitions::fixture::row(), &[("execution_count", Val::Int(9_007_199_254_740_993))]);
    let native = decode_native(&row, &layout).unwrap();
    assert!(native.batch_plan.payload.is_available());
    assert_eq!(native.database_last_query_plan_stats, Some(false));
    assert_eq!(native.statement_executions.as_deref(), Some("9007199254740993"));
    assert_eq!(native.last_start_without_offset.as_deref(), Some("2020-01-01T08:00:00.0030000"));
    assert!(!serde_json::to_string(&native).unwrap().contains("private-value"));
    let unsupported = decode_native(&replace(&row, &[("plan_handle", Val::Bytes(vec![0; 64]))]), &layout).unwrap();
    assert!(unsupported.statement_executions.is_none());
    assert!(select_sql(&layout).contains(cached_statements::DATABASE_PREDICATE));
}

pub(crate) fn tvp_row() -> Rec {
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
        &crate::cached_definitions::fixture::row(),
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

#[test]
fn retained_statement_prefix_requires_known_clear_encryption() {
    let layout = Layout {
        maximum_bytes: 4096,
        maximum_statement_bytes: retained::MAX_STATEMENT_BYTES,
        database_setting: Some(true),
    };
    let row = tvp_row();
    let clear = decode_native(&replace(&row, &[("encrypted", Val::Int(0))]), &layout).unwrap();
    assert!(clear.statement.payload.is_available());
    assert!(clear.statement.native_sha256.is_some());

    let unknown = replace(&row, &[("encrypted", Val::Null)]);
    let withheld = replace(
        &unknown,
        &[("text_prefix", Val::Null), ("text_complete", Val::Null), ("source_text_bytes", Val::Null)],
    );
    for row in [unknown, withheld] {
        let definition = decode_native(&row, &layout).unwrap();
        assert_eq!(
            definition.statement.payload,
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::SourceUnavailable }
        );
        assert!(definition.statement.native_sha256.is_none());
    }
}

#[tokio::test]
async fn statement_retention_intersects_the_existing_budget_and_never_adds_a_native_read() {
    let budget = CollectionBudget { max_sql_bytes: 16, ..Default::default() };
    let mut io = FakeRead::new(vec![Ok(vec![feature(1, 1)]), Ok(vec![Rec::of(&[("value", Val::Int(1))])])]);
    let layout = layout(&mut io, &budget).await.unwrap().unwrap();
    assert_eq!(io.calls.len(), 2);
    assert_eq!(layout.maximum_statement_bytes, 16);
    assert!(
        (layout.maximum_bytes + layout.maximum_statement_bytes) * JSON_BYTES_PER_UTF16_BYTE + RECORD_METADATA_BYTES
            <= budget.page_bytes as usize
    );
    let record = decode_native(&tvp_row(), &layout).unwrap();
    assert!(matches!(
        record.statement.payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
    ));
    assert!(record.batch_plan.payload.is_available());
    let sql = select_sql(&layout);
    assert_eq!(sql.matches("sys.dm_exec_query_plan_stats(").count(), 1);
    assert!(sql.contains("sys.parameters") && sql.contains("sys.table_types"));
}
