use crate::catalog::reads::optional_columns::{OptionalColumns, fixture::rows};
use crate::catalog::reads::tables::fixture::{row, without_full_text};
use crate::catalog::reads::tables::full_text::decode;
use crate::catalog::tables::MssqlFullTextChangeTracking;
use crate::row::{NativeRow, Val, replace};
use culprit_mssql_portable::reports::catalog::MssqlCatalogAvailability;

#[test]
fn enabled_disabled_tracking_and_last_crawl_remain_independent_native_catalog_values() {
    for (native_tracking, tracking) in [
        ("M", MssqlFullTextChangeTracking::Manual),
        ("A", MssqlFullTextChangeTracking::Automatic),
        ("O", MssqlFullTextChangeTracking::Off),
    ] {
        for enabled in [false, true] {
            let row = replace(
                &row(),
                &[
                    ("full_text_enabled", Val::Int(i64::from(enabled))),
                    ("full_text_change_tracking", Val::Text(native_tracking.into())),
                ],
            );
            let state = decode(&row, 100).unwrap();
            assert_eq!(state.availability, MssqlCatalogAvailability::Available);
            let index = state.index.unwrap();
            assert_eq!(index.enabled, Some(enabled));
            assert_eq!(index.change_tracking, Some(tracking));
            assert_eq!(index.last_crawl_completed, Some(true));
            assert_eq!(index.unique_index_id, Some(1));
            assert_eq!(index.catalog_id, Some(3));
        }
    }
}

#[test]
fn native_null_fields_do_not_erase_known_index_presence_or_become_false() {
    let indexed = replace(&without_full_text(0), &[("full_text_object_id", Val::Int(100))]);
    let state = decode(&indexed, 100).unwrap();
    let index = state.index.unwrap();
    assert!(index.enabled.is_none());
    assert!(index.change_tracking.is_none());
    assert!(index.last_crawl_completed.is_none());
    assert!(index.unique_index_id.is_none());
    assert!(index.catalog_id.is_none());
    let absent = decode(&without_full_text(0), 100).unwrap();
    assert_eq!(absent.availability, MssqlCatalogAvailability::Available);
    assert!(absent.index.is_none());
    for availability in [1, 2, 3] {
        let unknown = decode(&without_full_text(availability), 100).unwrap();
        assert_ne!(unknown.availability, MssqlCatalogAvailability::Available);
        assert!(unknown.index.is_none());
    }
}

#[test]
fn foreign_table_partial_join_and_unavailable_payloads_cannot_supply_full_text_identity() {
    assert!(decode(&row(), 101).is_err());
    for availability in [1, 2, 3] {
        assert!(decode(&replace(&row(), &[("full_text_availability", Val::Int(availability))]), 100).is_err());
    }
    assert!(decode(&replace(&row(), &[("full_text_object_id", Val::Null)]), 100).is_err());
    for name in ["full_text_unique_index_id", "full_text_catalog_id"] {
        for id in [0, -1, i64::from(i32::MAX) + 1] {
            assert!(decode(&replace(&row(), &[(name, Val::Int(id))]), 100).is_err());
        }
    }
}

#[test]
fn unsupported_codes_and_malformed_native_fields_are_not_guessed_or_coerced() {
    for (name, value) in [
        ("full_text_availability", Val::Int(4)),
        ("full_text_availability", Val::Null),
        ("full_text_enabled", Val::Int(2)),
        ("full_text_last_crawl_completed", Val::Int(2)),
        ("full_text_change_tracking", Val::Text("AUTO".into())),
        ("full_text_change_tracking", Val::Text("X".into())),
        ("full_text_object_id", Val::Text("100".into())),
    ] {
        assert!(decode(&replace(&row(), &[(name, value)]), 100).is_err());
    }
}

/// A statement that names a view without the right to it, or a column that the release lacks, fails as a whole.
#[test]
fn a_statement_names_the_full_text_catalog_only_if_the_login_may_read_all_of_it() {
    let of = |answer: &[NativeRow]| super::projection(&OptionalColumns::decode(answer).unwrap());
    let columns: Vec<_> = super::columns().collect();
    let all = rows(&columns, 17, 3);
    let (fields, join) = of(&all);
    assert_eq!(join, "LEFT JOIN sys.fulltext_indexes ft ON ft.object_id=t.object_id");
    assert!(fields.contains("ft.is_enabled AS full_text_enabled"));
    assert!(fields.contains("0 AS full_text_availability"));
    let mut denied = all;
    denied[3] = replace(&denied[3], &[("may_read_column", Val::Int(0))]);
    let (fields, join) = of(&denied);
    assert!(join.is_empty() && !fields.contains("ft."), "{fields}");
    assert!(fields.contains("CAST(NULL AS bit) AS full_text_enabled"));
    assert!(fields.contains("2 AS full_text_availability"));
}

#[test]
fn the_tables_are_read_without_asking_the_full_text_service() {
    let query = crate::catalog::reads::tables::select_sql(&crate::catalog::reads::tables::fixture::layout(true));
    for forbidden in [
        "TableFulltext",
        "sys.dm_fts",
        "sys.fulltext_index_fragments",
        "crawl_start_date",
        "crawl_end_date",
        "IsIndexable",
        "DBCC",
    ] {
        assert!(!query.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn a_property_without_its_full_text_index_is_refused() {
    let absent = without_full_text(0);
    assert!(decode(&absent, 100).unwrap().index.is_none());
    for (name, value) in [
        ("full_text_unique_index_id", Val::Int(1)),
        ("full_text_catalog_id", Val::Int(5)),
        ("full_text_enabled", Val::Int(1)),
        ("full_text_change_tracking", Val::Text("A".into())),
        ("full_text_last_crawl_completed", Val::Int(1)),
    ] {
        assert!(decode(&replace(&absent, &[(name, value)]), 100).is_err(), "{name}");
    }
}
