use super::*;
use crate::catalog_scan::{SizeRead, table_query};
use crate::maintenance::{OPTIONS_SQL, heap_storage_sql};
use culprit_protocol::text_query::Row;
use serde_json::json;

/// No option set and options nobody read are different answers: only the first says that autovacuum is on.
#[test]
fn a_table_keeps_its_own_storage_options_through_the_table_read() {
    for sql in [
        table_query(170_000, SizeRead::Physical, None),
        table_query(170_000, SizeRead::CatalogEstimate, None),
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
