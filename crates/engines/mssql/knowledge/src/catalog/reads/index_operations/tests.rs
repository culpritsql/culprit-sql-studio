use super::fixture::{layout_row, row};
use super::*;
use crate::catalog::index_operations::MssqlIndexCounter::{LeafInserts, LeafUpdates, PageLockWaits, RowLockWaits};
use crate::catalog::index_operations::{MssqlIndexCounter, summary};
use crate::catalog::reads::index_operations::MAX_APPLICATION_ROWS;
use crate::row::{Val, invalid_data, lacks, replace};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use culprit_model::Counter;
use culprit_model::measurement::CounterUnit;
use culprit_protocol::CollectionStop;

async fn layout(sequential: bool, missing: &[&str]) -> Layout {
    Layout::read(&mut FakeRead::new(vec![Ok(vec![layout_row(sequential, missing)])])).await.unwrap()
}
#[tokio::test]
async fn columns_are_selected_before_reading_and_native_errors_are_not_retried() {
    let mut reader = FakeRead::new(vec![Ok(vec![layout_row(false, &["leaf_update_count", "hobt_id"])])]);
    let layout = Layout::read(&mut reader).await.unwrap();
    let probe = &reader.calls[0].sql;
    assert_eq!(probe.matches("FROM sys.system_columns").count(), 2);
    assert_eq!(probe.matches("OBJECT_ID(").count(), 2);
    assert!(probe.contains("OBJECT_ID(N'sys.indexes')"));
    let sql = select_sql(&layout);
    assert!(!sql.contains("s.leaf_update_count"));
    assert!(!sql.contains("i.optimize_for_sequential_key"));
    assert!(sql.contains("CAST(NULL AS bigint) AS hobt_id"));
    let decoded = decode(&row(), &layout).unwrap();
    assert!(!decoded.counters.contains_key(&LeafUpdates));
    assert!(select_sql(&self::layout(true, &[]).await).contains("i.optimize_for_sequential_key"));
    let mut failed = FakeRead::new(vec![Err(ReadError::Source(invalid_data()))]);
    assert!(application(&mut failed).await.is_err());
    assert_eq!(failed.calls.len(), 1);
    let mut hidden = FakeRead::new(vec![Ok(vec![replace(
        &layout_row(false, &["database_id"]),
        &[("metadata_visibility", Val::Null)],
    )])]);
    assert_eq!(Layout::read(&mut hidden).await.err().unwrap().code, culprit_model::ErrorCode::PermissionDenied);
}
#[tokio::test]
async fn decoding_preserves_exact_counters_nulls_hidden_names_and_only_direct_defaults() {
    let layout = layout(true, &[]).await;
    let native = replace(
        &row(),
        &[
            ("leaf_insert_count", Val::Int(9_007_199_254_740_993)),
            ("row_lock_wait_count", Val::Null),
            ("schema_name", Val::Null),
            ("hobt_id", Val::Int(i64::MAX)),
        ],
    );
    let fact = decode(&native, &layout).unwrap();
    assert_eq!(fact.counter(LeafInserts), Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(fact.counters.get(&RowLockWaits), Some(&None));
    assert_eq!(fact.counter(PageLockWaits), Some(Counter::new(0)));
    assert!(fact.schema.is_none());
    assert_eq!(fact.identity.hobt_id.as_deref(), Some("9223372036854775807"));
    assert_eq!(fact.leading_key_default, Some(crate::catalog::defaults::DefaultGenerator::Sequence));
    assert_eq!(fact.reset, culprit_model::ResetMarker::Unknown);
    for expression in ["N'GETDATE()'", "(dbo.next_value())", "(GETDATE()+1)"] {
        assert!(
            decode(&replace(&row(), &[("leading_default", Val::Text(expression.into()))]), &layout)
                .unwrap()
                .leading_key_default
                .is_none()
        );
    }
    assert!(decode(&replace(&row(), &[("leaf_insert_count", Val::Int(-1))]), &layout).is_err());
    assert_eq!(MssqlIndexCounter::RowLockWaitMs.unit(), CounterUnit::Milliseconds);
    assert_eq!(MssqlIndexCounter::LobFetchBytes.unit(), CounterUnit::Bytes);
    assert_eq!(MssqlIndexCounter::LobFetchPages.unit(), CounterUnit::Pages { bytes_per_page: 8192 });
}
#[tokio::test]
async fn partition_sums_are_exact_and_missing_partition_values_never_become_zero() {
    let layout = layout(true, &[]).await;
    let first = decode(
        &replace(
            &row(),
            &[
                ("row_lock_wait_count", Val::Int(3)),
                ("row_lock_wait_in_ms", Val::Int(7)),
                ("leaf_insert_count", Val::Int(9_007_199_254_740_993)),
                ("optimize_sequential", Val::Int(1)),
            ],
        ),
        &layout,
    )
    .unwrap();
    let mut second = first.clone();
    second.identity.partition_number = 2;
    second.counters.insert(LeafInserts, Some(Counter::new(1)));
    let summary = summary::summarize(&[first.clone(), second.clone()]).unwrap();
    let contention = summary.contention.values().next().unwrap();
    assert_eq!(contention.row_lock_waits, 6.0);
    assert_eq!(contention.row_lock_wait_ms, 14.0);
    assert_eq!(contention.leaf_inserts, Some(9_007_199_254_740_994.0));
    assert!(contention.sequential_key);
    assert_eq!(contention.optimize_for_sequential_key, Some(true));
    second.counters.insert(RowLockWaits, None);
    let partial = summary::summarize(&[first, second]).unwrap();
    assert!(partial.contention.is_empty());
    assert!(!partial.contention_complete);
    let mut heap = decode(&replace(&row(), &[("index_id", Val::Int(0)), ("index_name", Val::Null)]), &layout).unwrap();
    let summary = summary::summarize(&[heap.clone()]).unwrap();
    assert_eq!(summary.forwarded.values().next(), Some(&0.0));
    heap.schema = None;
    let partial = summary::summarize(&[heap]).unwrap();
    assert!(!partial.forwarded_complete);
    assert!(partial.forwarded.is_empty());
}

#[tokio::test]
async fn a_measured_zero_is_retained_as_a_baseline_without_inventing_a_reset_epoch() {
    let layout = layout(true, &[]).await;
    let native = decode(&row(), &layout).unwrap();
    let summary = summary::summarize(&[native]).unwrap();
    assert!(summary.contention_complete);
    assert_eq!(summary.contention.len(), 1);
    let contention = summary.contention.values().next().unwrap();
    assert_eq!(contention.lock_waits(), 0.0);
    assert_eq!(contention.lock_wait_ms(), 0.0);
    assert_eq!(contention.lock_escalations, 0.0);
    assert_eq!(contention.reset, culprit_model::ResetMarker::Unknown);
}
#[tokio::test]
async fn exact_catalog_names_keep_case_sensitive_objects_separate_and_rows_are_bounded() {
    let layout = layout(true, &[]).await;
    let first = decode(&replace(&row(), &[("row_lock_wait_count", Val::Int(1))]), &layout).unwrap();
    let mut second = first.clone();
    second.identity.object_id = 101;
    second.object = Some("orders".into());
    let summary = summary::summarize(&[first, second]).unwrap();
    assert_eq!(summary.contention.len(), 2);
    let mut reader = FakeRead::new(vec![Ok(vec![layout_row(true, &[])]), Ok(vec![row(); MAX_APPLICATION_ROWS + 1])]);
    assert_eq!(application(&mut reader).await.err().unwrap().detail, CollectionStop::RowLimit.error().detail);
    assert_eq!(reader.calls.len(), 2);
    assert_eq!(reader.calls[1].limit, MAX_APPLICATION_ROWS + 1);
}

#[tokio::test]
async fn a_counter_that_can_not_be_right_costs_only_its_own_table_or_index() {
    let of = |object: i64, name: &str, index: i64, changes: &[(&str, Val)]| {
        let named =
            [("object_id", Val::Int(object)), ("object_name", Val::Text(name.into())), ("index_id", Val::Int(index))];
        replace(&replace(&row(), &named), changes)
    };
    let rows = vec![
        of(1, "a", 0, &[("index_name", Val::Null), ("forwarded_fetch_count", Val::Int(-1))]),
        of(2, "b", 0, &[("index_name", Val::Null)]),
        of(3, "c", 1, &[("row_lock_wait_in_ms", Val::Int(-1))]),
        of(4, "d", 1, &[]),
    ];
    let mut reader = FakeRead::new(vec![Ok(vec![layout_row(true, &[])]), Ok(rows)]);
    let read = application(&mut reader).await.unwrap();
    assert_eq!(read.summary.forwarded.keys().map(|(_, table)| table.as_str()).collect::<Vec<_>>(), ["b"]);
    assert_eq!(read.summary.contention.keys().map(|(_, table, _)| table.as_str()).collect::<Vec<_>>(), ["d"]);
    assert!(!read.summary.forwarded_complete && !read.summary.contention_complete);
    assert_eq!(read.unread_counts(&crate::sources::FORWARDED_FETCHES), [lacks("forwarded_fetch_count", 1)]);
    assert_eq!(read.unread_counts(&crate::sources::INDEX_CONTENTION), [lacks("row_lock_wait_in_ms", 1)]);
}

/// The next part goes on after the last table that came, so the rows have to come in the order of the tables. The function
/// itself has no order, and while an index is built, it can have two rows for one partition.
#[tokio::test]
async fn the_counters_of_a_part_come_in_the_order_of_the_tables_and_without_a_column_that_the_server_lacks() {
    for missing in [&[][..], &["hobt_id", "leaf_update_count"]] {
        let sql = layout::window_sql(&layout(true, missing).await, CatalogWindow::Between);
        let (aside, rows) = sql.split_once(";\nSELECT TOP(@P1) ").unwrap();
        assert!(aside.contains(" place int IDENTITY NOT NULL"));
        assert!(aside.contains("PRIMARY KEY(object_id,index_id,partition_number,place)"));
        assert!(aside.contains("s.object_id BETWEEN CONVERT(int,@P2) AND CONVERT(int,@P3)"));
        assert!(
            rows.contains("o.is_ms_shipped=0") && rows.contains(" ORDER BY s.object_id,s.index_id,s.partition_number ")
        );
        for column in ["hobt_id", "leaf_update_count", "leaf_insert_count"] {
            let is_there = !missing.contains(&column);
            assert_eq!(aside.contains(&format!(",{column} bigint NULL")), is_there, "{column}");
            assert_eq!(aside.contains(&format!(",s.{column}")), is_there, "{column}");
            assert_eq!(rows.contains(&format!("s.{column}")), is_there, "{column}");
        }
    }
}
