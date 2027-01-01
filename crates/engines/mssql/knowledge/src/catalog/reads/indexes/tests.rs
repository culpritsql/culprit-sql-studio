use super::fixture::{columns, decode, layout, row};
use super::*;
use crate::row::{Val, replace};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use culprit_model::Counter;
use culprit_mssql_portable::reports::catalog::{MssqlIndexParentKind, MssqlIndexUsage};
use culprit_protocol::CollectionStop;

fn cold() -> NativeRow {
    replace(
        &row(),
        &[
            ("usage_row_present", Val::Int(0)),
            ("user_seeks", Val::Null),
            ("user_scans", Val::Null),
            ("user_lookups", Val::Null),
            ("user_updates", Val::Null),
            ("last_user_seek", Val::Null),
            ("last_user_scan", Val::Null),
            ("last_user_lookup", Val::Null),
            ("last_user_update", Val::Null),
            ("display_last_read", Val::Null),
            ("counted_since", Val::Null),
        ],
    )
}
#[tokio::test]
async fn shared_index_projection_keeps_column_names_order_exact_counts_and_redacted_filters() {
    let raw = decode(&row(), &layout(IndexState::Use)).unwrap();
    let MssqlIndexUsage::Observed(usage) = &raw.snapshot.usage else { panic!("usage") };
    assert_eq!(usage.user_seeks, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(usage.reset, culprit_model::ResetMarker::At("2026-11-10T05:00:10Z".into()));
    assert!(!serde_json::to_string(&raw.snapshot).unwrap().contains("private-owner"));
    assert!(raw.snapshot.key().is_ok());
    let app = raw.project().unwrap().row;
    assert_eq!(app.columns, vec!["id", "owner\u{1f}name DESC"]);
    assert_eq!(app.include, vec!["payload"]);
    assert_eq!(app.filter.as_deref(), Some("([owner]=N'private-owner')"));
    assert_eq!(app.writes, Some(3.0));
    let mut reader = FakeRead::new(vec![Ok(columns()), Ok(vec![row()])]);
    assert_eq!(application(&mut reader, IndexState::Use).await.unwrap().state, IndexState::Use);
    assert!(reader.calls[1].sql.contains("FOR JSON PATH"));
}
#[test]
fn absent_native_row_unsupported_usage_and_a_measured_zero_remain_distinct() {
    let absent = decode(&cold(), &layout(IndexState::Use)).unwrap();
    let MssqlIndexUsage::Observed(usage) = &absent.snapshot.usage else { panic!("observation") };
    assert!(!usage.row_present && usage.user_seeks.is_none());
    assert_eq!(usage.reset, culprit_model::ResetMarker::Unknown, "an index without a row dates nothing");
    assert_eq!(absent.project().unwrap().row.reads, Some(0.0));
    let not_requested = decode(&cold(), &layout(IndexState::CatalogSize)).unwrap();
    assert_eq!(not_requested.snapshot.usage, MssqlIndexUsage::NotCollected);
    assert!(not_requested.project().unwrap().row.reads.is_none());
    for change in [("type", Val::Int(4)), ("parent_memory_optimized", Val::Int(1))] {
        let unsupported = decode(&replace(&cold(), &[change]), &layout(IndexState::Use)).unwrap();
        assert_eq!(unsupported.snapshot.usage, MssqlIndexUsage::NotApplicable);
        assert!(unsupported.project().unwrap().row.reads.is_none());
    }
    let measured = replace(&row(), &[("user_seeks", Val::Int(0))]);
    let measured = decode(&measured, &layout(IndexState::Use)).unwrap();
    let MssqlIndexUsage::Observed(usage) = &measured.snapshot.usage else { panic!("observation") };
    assert!(usage.row_present);
    assert_eq!(usage.user_seeks, Some(Counter::new(0)));
}
#[test]
fn malformed_flags_counters_columns_and_unreadable_filters_never_become_defaults() {
    for change in [
        ("type", Val::Int(0)),
        ("is_unique", Val::Null),
        ("user_updates", Val::Int(-1)),
        ("index_columns", Val::Text("null".into())),
        ("last_user_seek", Val::Text("2026-11-10T07:00:00Z".into())),
    ] {
        assert!(decode(&replace(&row(), &[change]), &layout(IndexState::Use)).is_err());
    }
    let unknown = decode(&replace(&row(), &[("user_seeks", Val::Null)]), &layout(IndexState::Use)).unwrap();
    assert_eq!(unknown.project().unwrap().row.reads, None, "a missing count isn't 0 reads");
    let restricted =
        decode(&replace(&row(), &[("filter_bytes", Val::Null), ("filter_value", Val::Null)]), &layout(IndexState::Use))
            .unwrap();
    assert_eq!(restricted.project().unwrap_err().code, culprit_model::ErrorCode::PermissionDenied);
}
#[tokio::test]
async fn an_index_without_one_usage_counter_keeps_the_others_and_is_never_called_unused() {
    let index = |id, seeks| replace(&row(), &[("index_id", Val::Int(id)), ("user_seeks", Val::Int(seeks))]);
    let mut reader = FakeRead::new(vec![Ok(columns()), Ok(vec![index(2, 0), index(3, -1), index(4, 7)])]);
    let read = application(&mut reader, IndexState::Use).await.unwrap();
    let reads = read.table_indexes.iter().map(|index| index.row.reads.is_some()).collect::<Vec<_>>();
    assert_eq!(reads, [true, false, true], "an unknown count of seeks isn't 0 reads");
    assert!(read.table_indexes.iter().all(|index| index.row.writes == Some(3.0)));
    let [gap] = read.unread_counts.as_slice() else { panic!("{:?}", read.unread_counts) };
    assert_eq!((gap.column.as_str(), gap.rows, gap.rows_left_out), ("user_seeks", 1, false));
}
/// The read sets the sizes and the use aside before it lists the indexes. One that somebody creates in between has neither,
/// and a server that had no time to count its reads doesn't say that there were none.
#[tokio::test]
async fn nobody_knows_how_often_an_index_was_read_that_appeared_during_the_read() {
    let none = Val::Text("[]".into());
    let unused = replace(&cold(), &[("modified_without_offset", Val::Text("2026-11-16T22:00:00.123".into()))]);
    let without = |id, fields: &[(&str, Val)]| {
        let row = replace(&unused, &[("index_id", Val::Int(id)), ("reserved_bytes", Val::Null)]);
        replace(&replace(&row, &[("configuration_partitions", none.clone())]), fields)
    };
    let rows = vec![
        unused.clone(),
        without(3, &[]),
        without(4, &[("is_disabled", Val::Int(1))]),
        without(5, &[("type", Val::Int(3)), ("type_desc", Val::Text("XML".into()))]),
    ];
    let mut reader = FakeRead::new(vec![Ok(columns()), Ok(rows.clone())]);
    let read = application(&mut reader, IndexState::Use).await.unwrap();
    let found: Vec<_> = read.table_indexes.iter().map(|index| &index.row).collect();
    let [unused, appeared, disabled, xml] = found.as_slice() else { panic!("{}", found.len()) };
    assert_eq!((appeared.reads, appeared.writes, appeared.size_bytes), (None, None, None));
    // These have no size in any read, so nothing says that they are new.
    assert_eq!((unused.reads, disabled.reads, xml.reads), (Some(0.0), Some(0.0), Some(0.0)));
    // Somebody changed the table yesterday. That says nothing about the age of the index, so the counters decide.
    assert!(unused.created_at_latest.is_none() && unused.size_bytes.is_some());
    assert!(!culprit_check_kit::index_findings::too_new(unused, "2026-11-17T22:00:00Z"));
    // The login may see the use of indexes, also when one of them has none yet.
    let layout = layout(IndexState::Use);
    for row in &rows {
        assert!(!<Indexes as CatalogRecipe>::usage_withheld(&decode(row, &layout).unwrap().snapshot));
    }
    let refused =
        decode(&replace(&rows[0], &[("usage_row_present", Val::Null)]), &super::fixture::layout(IndexState::Size));
    assert!(<Indexes as CatalogRecipe>::usage_withheld(&refused.unwrap().snapshot));
}
#[tokio::test]
async fn an_index_keeps_everything_that_the_server_does_not_refuse() {
    let denied = || Err(ReadError::Source(culprit_model::Error::new(ErrorCode::PermissionDenied, "fixture")));
    let columnstore = |sql: &str| sql.contains("i.type NOT IN (5,6)");
    let (usage, sizes) = ("sys.dm_db_index_usage_stats", "sys.dm_db_partition_stats");
    // A login with rights on its database only: the server keeps to itself how often an index was used.
    let mut reader = FakeRead::new(vec![Ok(columns()), denied(), Ok(vec![cold()])]);
    let read = application(&mut reader, IndexState::Use).await.unwrap();
    assert_eq!(read.state, IndexState::Size);
    assert!(read.table_indexes[0].row.reads.is_none());
    let [first, second] = &reader.calls[1..] else { panic!("{}", reader.calls.len()) };
    assert!(first.sql.contains(usage) && first.sql.contains(sizes));
    assert!(first.sql.contains("us.user_seeks"));
    assert!(second.sql.contains("CAST(NULL AS bigint) AS user_seeks"));
    assert!(!second.sql.contains("us.user_seeks"));
    assert!(!second.sql.contains(usage) && second.sql.contains(sizes) && !columnstore(&second.sql));
    // One without any of them still sees the catalog.
    let mut reader = FakeRead::new(vec![Ok(columns()), denied(), denied(), Ok(vec![cold()])]);
    assert_eq!(application(&mut reader, IndexState::Use).await.unwrap().state, IndexState::CatalogSize);
    let last = &reader.calls[3].sql;
    assert!(!last.contains(usage) && !last.contains(sizes) && columnstore(last));
    let mut reader = FakeRead::new(vec![Ok(columns()), denied()]);
    let refused = application(&mut reader, IndexState::CatalogSize).await.err().unwrap();
    assert_eq!((refused.code, reader.calls.len()), (ErrorCode::PermissionDenied, 2));
    for stop in [CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed, CollectionStop::RowLimit] {
        let mut reader = FakeRead::new(vec![Ok(columns()), Err(ReadError::Stopped(stop))]);
        assert!(application(&mut reader, IndexState::Use).await.is_err());
        assert_eq!(reader.calls.len(), 2);
    }
}

#[tokio::test]
async fn a_capture_asks_what_the_server_shows_before_its_first_row() {
    let denied = || ReadError::Source(culprit_model::Error::new(ErrorCode::PermissionDenied, "fixture"));
    let shown = async |answer| shown_state(&mut FakeRead::new(vec![answer])).await;
    assert_eq!(shown(Ok(vec![])).await.unwrap(), IndexState::Use, "the server just started and has counted nothing");
    assert_eq!(shown(Err(denied())).await.unwrap(), IndexState::Size);
    assert!(shown(Err(ReadError::Stopped(CollectionStop::TimedOut))).await.is_err(), "that says nothing about rights");
}

fn indexed_view_row() -> NativeRow {
    replace(
        &cold(),
        &[
            ("parent_native_type", Val::Text("V".into())),
            ("parent_memory_optimized", Val::Null),
            ("object_id", Val::Int(101)),
            ("parent_name", Val::Text("Revenue".into())),
            ("has_filter", Val::Int(0)),
            ("filter_bytes", Val::Null),
            ("filter_value", Val::Null),
        ],
    )
}
#[tokio::test]
async fn mixed_native_parent_rows_never_project_indexed_views_into_table_advice() {
    let mut reader = FakeRead::new(vec![Ok(columns()), Ok(vec![cold(), indexed_view_row()])]);
    let read = application(&mut reader, IndexState::Use).await.unwrap();
    assert_eq!(read.retained_index_rows, 2);
    assert!(read.parent_prefix_complete);
    assert_eq!(read.table_indexes.len(), 1);
    assert_eq!(read.indexed_views.len(), 1);
    let view = &read.indexed_views[0];
    assert_eq!(view.parent_kind, MssqlIndexParentKind::IndexedView);
    assert_eq!(view.parent_memory_optimized, None);
    assert_eq!(view.configuration.as_ref().unwrap().parent_kind, view.parent_kind);
    assert!(decode(&indexed_view_row(), &layout(IndexState::Use)).unwrap().project().is_err());
    assert_eq!(reader.calls.len(), 2);
    let sql = &reader.calls[1].sql;
    assert!(
        sql.contains("o.type IN('U','V')")
            && sql.contains("FROM @listed k JOIN sys.objects o ON o.object_id=k.object_id")
    );
    assert!(sql.contains("LEFT JOIN sys.tables native_table ON native_table.object_id=k.object_id"));
    // An order inside a table would make the server sort the wide rows.
    assert!(sql.contains("ORDER BY k.object_id OPTION("));
    assert!(!sql.contains("sys.sql_modules") && !sql.contains("OBJECT_DEFINITION"));
}
#[test]
fn native_parent_bit_kind_constraint_and_columnstore_mismatches_refuse_instead_of_guessing_a_table() {
    for changes in [
        vec![("parent_native_type", Val::Null)],
        vec![("parent_native_type", Val::Text("P".into()))],
        vec![("parent_memory_optimized", Val::Int(0))],
        vec![("type", Val::Int(1)), ("type_desc", Val::Text("CLUSTERED".into())), ("is_unique", Val::Int(0))],
        vec![("is_primary_key", Val::Int(1))],
        vec![("type", Val::Int(5))],
    ] {
        assert!(decode(&replace(&indexed_view_row(), &changes), &layout(IndexState::Use)).is_err(), "{changes:?}");
    }
    assert!(decode(&replace(&cold(), &[("parent_memory_optimized", Val::Null)]), &layout(IndexState::Use)).is_err());
}
#[tokio::test]
async fn a_combined_parent_limit_keeps_a_partial_prefix_but_checks_the_unretained_row() {
    let rows = (0..=APPLICATION_INDEXES)
        .map(|offset| replace(&cold(), &[("object_id", Val::Int(100 + offset as i64))]))
        .collect::<Vec<_>>();
    let mut reader = FakeRead::new(vec![Ok(columns()), Ok(rows.clone())]);
    let read = application(&mut reader, IndexState::CatalogSize).await.unwrap();
    assert_eq!(read.retained_index_rows, APPLICATION_INDEXES);
    assert_eq!(read.table_indexes.len(), APPLICATION_INDEXES);
    assert!(!read.parent_prefix_complete);
    assert_eq!(reader.calls.len(), 2);
    let mut invalid = rows;
    *invalid.last_mut().unwrap() = replace(&indexed_view_row(), &[("parent_native_type", Val::Null)]);
    let mut reader = FakeRead::new(vec![Ok(columns()), Ok(invalid)]);
    assert!(application(&mut reader, IndexState::CatalogSize).await.is_err());
    assert_eq!(reader.calls.len(), 2);
}
