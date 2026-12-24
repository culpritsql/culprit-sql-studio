use super::fixture::{feature, original, tvp_row};
use super::retained_definitions_fixture::select_sql;
use super::*;
use crate::plan_cache::definitions::MssqlRetainedPlanDefinition;
use crate::row::{Val, replace};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use culprit_model::Counter;
use culprit_model::plan::PayloadUnavailable;

fn decode_native(row: &NativeRow, layout: &Layout) -> Result<MssqlRetainedPlanDefinition> {
    original(row, layout, None, crate::test_support::engine()).map(|read| read.definition)
}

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
    let row = replace(
        &crate::plan_cache::reads::cached_definitions::fixture::row(),
        &[("execution_count", Val::Int(9_007_199_254_740_993))],
    );
    let native = decode_native(&row, &layout).unwrap();
    assert!(native.batch_plan.payload.is_available());
    assert_eq!(native.database_last_query_plan_stats, Some(false));
    assert_eq!(native.statement_executions, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(native.last_start_without_offset.as_deref(), Some("2020-01-01T08:00:00.0030000"));
    assert!(!serde_json::to_string(&native).unwrap().contains("private-value"));
    let unsupported = decode_native(&replace(&row, &[("plan_handle", Val::Bytes(vec![0; 64]))]), &layout).unwrap();
    assert!(unsupported.statement_executions.is_none());
    assert!(select_sql(&layout).contains(cached_statements::DATABASE_PREDICATE));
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
    let mut io = FakeRead::new(vec![Ok(vec![feature(1, 1)]), Ok(vec![NativeRow::of(&[("value", Val::Int(1))])])]);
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
