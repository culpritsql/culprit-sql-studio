use super::*;
use crate::catalog_scan::{SizeRead, Which, table_query};
use crate::maintenance::{OPTIONS_SQL, heap_storage_sql};
use culprit_model::limits::MAX_RESULT_ROWS;
use culprit_protocol::text_query::Row;
use serde_json::json;

/// No option set and options nobody read are different answers: only the first says that autovacuum is on.
#[test]
fn a_table_keeps_its_own_storage_options_through_the_table_read() {
    for sql in [
        table_query(170_000, SizeRead::Physical, Which::First(MAX_RESULT_ROWS)),
        table_query(170_000, SizeRead::CatalogEstimate, Which::First(MAX_RESULT_ROWS)),
        heap_storage_sql(170_000),
    ] {
        assert!(sql.contains(&format!("{OPTIONS_SQL} AS options")), "{sql}");
    }
    // The TOAST table's own row has these settings, and nothing there says whose they are.
    assert!(OPTIONS_SQL.contains("'toast.' || o") && OPTIONS_SQL.contains("t.oid = c.reltoastrelid"));
    let options = |recorded: Option<Option<&str>>| {
        let row = Row::from_fields(
            [
                ("relation_id", Some("24576")),
                ("native_stats", Some("{}")),
                ("schema_name", Some("public")),
                ("table_name", Some("events")),
            ]
            .into_iter()
            .chain(recorded.map(|value| ("options", value)))
            .map(|(name, value)| (name.to_owned(), value.map(str::to_owned))),
        );
        let table = relations::project(&relations::table(&row, "16384").unwrap());
        table.storage.map(|storage| {
            assert_eq!((storage.hot_updates, storage.bloat_bytes, storage.fillfactor), (None, None, None));
            storage.options
        })
    };
    assert_eq!(
        options(Some(Some("fillfactor=70,toast.autovacuum_enabled=off"))).unwrap(),
        ["fillfactor=70", "toast.autovacuum_enabled=off"]
    );
    assert_eq!(options(Some(Some(""))).unwrap(), [""; 0]);
    let endless = format!("fillfactor={}", "7".repeat(3_000));
    assert_eq!(options(Some(Some(&endless))), None, "too long to record");
    assert_eq!(options(Some(None)), None);
    assert_eq!(options(None), None);
}

/// It is -1 for a partitioned table that somebody analyzed. No size is negative, so this one table made the collector
/// refuse the whole read, and the database had no tables in its archive.
#[test]
fn a_size_from_the_catalog_never_takes_the_page_count_of_a_table_as_it_is() {
    let sql = table_query(180_000, SizeRead::CatalogEstimate, Which::First(MAX_RESULT_ROWS));
    assert_eq!(sql.matches("c.relpages").count(), 3, "{sql}");
    assert_eq!(sql.matches("greatest(c.relpages, 0)").count(), 3, "{sql}");
}

#[test]
fn native_json_oid_preserves_exact_positive_32_bit_string_identity() {
    for oid in ["1", "42", "4294967295"] {
        let row = json!({"datid":oid});
        assert_eq!(json_oid(&row, "datid").unwrap(), oid);
    }
}
#[test]
fn native_json_oid_refuses_other_json_types_zero_overflow_and_noncanonical_text() {
    assert!(json_oid(&json!({}), "datid").is_err());
    for oid in [
        json!(null),
        json!(true),
        json!(42),
        json!(42.0),
        json!(["42"]),
        json!({"value":"42"}),
        json!(""),
        json!("0"),
        json!("00"),
        json!("042"),
        json!("+42"),
        json!("-42"),
        json!(" 42"),
        json!("42 "),
        json!("0x2a"),
        json!("4294967296"),
    ] {
        assert_eq!(
            CollectionStop::from_error(&json_oid(&json!({"datid":oid.clone()}), "datid").unwrap_err()),
            CollectionStop::InvalidPage,
            "{oid}"
        );
    }
}

/// Whoever adds up the days without a read has to know when the counter started and what it can't see.
#[test]
fn a_saved_index_says_since_when_its_scans_count_and_whether_its_table_has_children() {
    let sql = crate::catalog_scan::index_query(170_000, false, Which::First(MAX_RESULT_ROWS));
    assert!(sql.contains("AS counted_since") && sql.contains("t.relhassubclass AS table_has_children"));
    let read = |counted_since: Option<&str>| {
        let row = Row::from_fields(
            [
                ("index_oid", Some("24580")),
                ("table_oid", Some("24576")),
                ("schema_name", Some("public")),
                ("table_name", Some("events")),
                ("index_name", Some("by_day")),
                ("has_predicate", Some("f")),
                ("table_has_children", Some("f")),
                ("idx_scan", Some("0")),
                ("counted_since", counted_since),
            ]
            .map(|(name, value)| (name.to_owned(), value.map(str::to_owned))),
        );
        let index = indexes::decode(row, Some("16384"), crate::reads::fixture_owner().grammar()).unwrap().native;
        assert_eq!(index.catalog.properties["table_has_children"], "f");
        index.counters.counters.into_iter().find(|counter| counter.key == "idx_scan").unwrap().reset
    };
    let start = "2026-05-01T00:00:00Z";
    assert_eq!(read(Some(start)), culprit_model::ResetMarker::At(start.into()));
    assert_eq!(read(None), culprit_model::ResetMarker::Unknown);
}

/// The live scan and the saved capture ask the same question, and the answer stays with the index.
#[test]
fn an_index_that_isnt_valid_keeps_what_the_server_knew_about_its_build() {
    let read = |valid: &str, build: Option<&str>| {
        let row = Row::from_fields(
            [
                ("index_oid", Some("24580")),
                ("table_oid", Some("24576")),
                ("schema_name", Some("public")),
                ("table_name", Some("events")),
                ("index_name", Some("by_day")),
                ("has_predicate", Some("f")),
                ("indisready", Some("t")),
                ("native_valid", Some(valid)),
                ("build", build),
                ("idx_scan", Some("0")),
            ]
            .map(|(name, value)| (name.to_owned(), value.map(str::to_owned))),
        );
        let read = indexes::decode(row, None, crate::reads::fixture_owner().grammar()).unwrap();
        assert_eq!(read.native.catalog.properties.get("build").map(String::as_str), build);
        (read.portable.is_disabled, read.portable.is_unfinished(), read.portable.reads)
    };
    assert_eq!(read("t", None), (false, false, Some(0.0)));
    assert_eq!(read("f", Some("left")), (true, false, Some(0.0)));
    assert_eq!(read("f", Some("running")), (false, true, None));
    assert_eq!(read("f", None), (true, true, None));
}
