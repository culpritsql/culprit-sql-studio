use super::fixture::{columns, decode};
use crate::catalog::MssqlCatalogAvailability;
use crate::catalog::reads::indexes::{IndexState, Layout, fixture};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use serde_json::json;

fn row() -> NativeRow {
    crate::catalog::reads::indexes::fixture::columnstore_row()
}

fn layout() -> Layout {
    fixture::layout(IndexState::CatalogSize)
}

#[tokio::test]
async fn the_same_native_projection_reaches_scan_and_snapshot_with_exact_owner_and_configured_units() {
    let raw = decode(&row(), &layout()).unwrap();
    let expected = raw.snapshot.columnstore.as_ref().unwrap().clone();
    assert_eq!(expected.table, raw.snapshot.parent_object);
    assert_eq!(expected.index_id, raw.snapshot.index_id);
    assert_eq!(expected.compression_delay_minutes, Some(15));
    assert_eq!(expected.columns[0].column_id, 3);
    assert_eq!(expected.columns[0].column_store_order_ordinal, Some(1));
    assert_eq!(expected.columns[1].column_store_order_ordinal, Some(0));
    assert_eq!(expected.data_clustering_availability, MssqlCatalogAvailability::Unsupported);
    assert_eq!(raw.project().unwrap().native.and_then(|m| m.columnstore), Some(expected.clone()));
    let mut reader = FakeRead::new(vec![Ok(columns()), Ok(vec![row()])]);
    let read = crate::catalog::reads::indexes::application(&mut reader, IndexState::CatalogSize).await.unwrap();
    assert_eq!(read.state, IndexState::CatalogSize);
    let indexes = read.table_indexes;
    assert_eq!(indexes[0].native.as_ref().and_then(|m| m.columnstore.clone()), Some(expected));
    assert_eq!(reader.calls.len(), 2, "the layout, and all data in one statement");
}

#[test]
fn automatic_null_zero_and_unavailable_fields_do_not_collapse_into_each_other() {
    for (status, minutes) in [(0, None), (0, Some(0)), (0, Some(15)), (1, None), (2, None), (3, None)] {
        let value = minutes.map(Val::Int).unwrap_or(Val::Null);
        let raw = decode(
            &replace(&row(), &[("compression_availability", Val::Int(status)), ("compression_delay", value)]),
            &layout(),
        )
        .unwrap();
        let configuration = raw.snapshot.columnstore.unwrap();
        assert_eq!(configuration.compression_delay_minutes, minutes.map(|value| value as u32));
        assert_eq!(
            configuration.compression_delay_availability,
            match status {
                0 => MssqlCatalogAvailability::Available,
                1 => MssqlCatalogAvailability::Unsupported,
                2 => MssqlCatalogAvailability::PermissionDenied,
                _ => MssqlCatalogAvailability::Unknown,
            }
        );
    }
}

#[tokio::test]
async fn optional_denied_or_unsupported_configuration_keeps_ordinary_indexes_without_a_retry() {
    for status in [1, 2, 3] {
        let mut value: serde_json::Value = serde_json::from_str(
            &crate::row::text(&crate::catalog::reads::indexes::fixture::row(), "index_columns").unwrap(),
        )
        .unwrap();
        for column in value.as_array_mut().unwrap() {
            column["column_store_order_ordinal"] = serde_json::Value::Null;
            column["data_clustering_ordinal"] = serde_json::Value::Null;
        }
        let row = replace(
            &crate::catalog::reads::indexes::fixture::row(),
            &[
                ("compression_availability", Val::Int(status)),
                ("ordering_availability", Val::Int(status)),
                ("clustering_availability", Val::Int(status)),
                ("index_columns", Val::Text(value.to_string())),
            ],
        );
        let mut reader = FakeRead::new(vec![Ok(columns()), Ok(vec![row])]);
        let indexes = crate::catalog::reads::indexes::application(&mut reader, IndexState::CatalogSize)
            .await
            .unwrap()
            .table_indexes;
        assert_eq!(indexes.len(), 1);
        assert!(indexes[0].native.as_ref().and_then(|m| m.columnstore.as_ref()).is_none());
        assert_eq!(indexes[0].row.columns, ["id", "owner\u{1f}name DESC"]);
        assert_eq!(reader.calls.len(), 2);
    }
}

#[test]
fn contradictory_statuses_native_numbers_and_missing_nullable_fields_are_refused() {
    for update in [
        ("compression_delay", Val::Int(-1)),
        ("compression_availability", Val::Int(9)),
        ("compression_availability", Val::Int(1)),
        ("clustering_availability", Val::Int(0)),
    ] {
        let field = update.0;
        let changed = replace(&row(), &[update]);
        if field == "clustering_availability" {
            assert!(
                decode(&changed, &layout()).is_ok(),
                "an available native NULL stays unknown, rather than becoming zero"
            );
        } else {
            assert!(decode(&changed, &layout()).is_err());
        }
    }
    for change in
        ["missing-order", "missing-clustering", "negative", "fractional", "too-wide", "unknown-field", "duplicate-id"]
    {
        let mut value: serde_json::Value =
            serde_json::from_str(&crate::row::text(&row(), "index_columns").unwrap()).unwrap();
        match change {
            "missing-order" => {
                value[0].as_object_mut().unwrap().remove("column_store_order_ordinal");
            }
            "missing-clustering" => {
                value[0].as_object_mut().unwrap().remove("data_clustering_ordinal");
            }
            "negative" => value[0]["column_store_order_ordinal"] = json!(-1),
            "fractional" => value[0]["column_store_order_ordinal"] = json!(1.5),
            "too-wide" => value[0]["column_store_order_ordinal"] = json!(256),
            "unknown-field" => value[0]["guessed_role"] = json!(true),
            "duplicate-id" => value[1]["column_id"] = value[0]["column_id"].clone(),
            _ => unreachable!(),
        }
        assert!(
            decode(&replace(&row(), &[("index_columns", Val::Text(value.to_string()))]), &layout()).is_err(),
            "{change}"
        );
    }
}

/// The server refuses a statement as a whole if it names a column that came with a later release.
#[test]
fn a_statement_names_only_the_columnstore_columns_of_its_release() {
    let sql = |release: usize| {
        let layouts = Layout::of_releases(IndexState::CatalogSize, 16_384);
        crate::catalog::reads::indexes::select_sql(&layouts[release])
    };
    let named = |sql: &str| {
        ["i.compression_delay", "ic.column_store_order_ordinal", "ic.data_clustering_ordinal"]
            .map(|column| sql.contains(column))
    };
    assert_eq!(named(&sql(0)), [true, false, false], "2017, and 2019 has the same");
    assert_eq!(named(&sql(1)), [true, true, false], "2022");
    assert_eq!(named(&sql(2)), [true, true, true], "2025");
    assert!(sql(1).contains("CAST(NULL AS tinyint) AS data_clustering_ordinal"));
    assert!(sql(1).contains("0 AS ordering_availability,1 AS clustering_availability"));
    for sql in [sql(0), sql(2)] {
        assert!(sql.contains("SELECT TOP(1025) ic.index_column_id"));
        assert!(sql.contains("ic.object_id=i.object_id AND ic.index_id=i.index_id"));
        assert!(sql.contains("FOR JSON PATH,INCLUDE_NULL_VALUES"));
        assert!(!sql.contains("column_store_row_group") && !sql.contains("COUNT_BIG("));
        assert!(!sql.contains("SUM(total_rows"));
    }
}
