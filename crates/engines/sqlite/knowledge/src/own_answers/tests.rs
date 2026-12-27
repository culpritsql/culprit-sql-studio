use super::*;
use crate::{
    file::SqliteFileHealth,
    foreign_keys::{BrokenForeignKey, BrokenForeignKeys},
};
use culprit_model::{ScanReference, measurement::CounterReading};
use culprit_protocol::own_rows::test_support::NoRows;

fn shared(mut fact: SqliteFact) -> String {
    let database = DatabaseIdentity::file(culprit_sqlite_portable::ID, "app", "/data/app.db".into());
    let kept = fact.redact_for_sharing(
        culprit_sqlite_portable::PROFILE.grammar,
        &database,
        &mut ObservedSourceId::new("health"),
        &mut NoRows,
    );
    assert!(matches!(kept, FactShareDisposition::Keep));
    serde_json::to_string(&fact).unwrap()
}

#[test]
fn a_shared_file_health_keeps_the_earlier_scan_without_its_password() {
    let mut earlier = ScanReference::dated("2026-03-01T10:00:00Z");
    earlier.id = Some("password=hunter2".into());
    let before = CounterReading { at: "2026-03-01T10:00:00Z".into(), count: 1024.0, reference: Some(earlier) };
    let health = SqliteFileHealth { wal_bytes: Some(4096.0), before: Some(before) };
    let text = shared(SqliteFact::FileHealth(Box::new(health)));
    assert!(text.contains("2026-03-01T10:00:00Z") && !text.contains("hunter2"), "{text}");
}

/// The row ID of a broken key can be a value of the table.
#[test]
fn the_row_ids_of_a_broken_key_are_neither_saved_nor_shared() {
    let key = BrokenForeignKey {
        table: "orders".into(),
        columns: vec!["customer_id".into()],
        parent: "customers".into(),
        rows: 2,
        more: false,
        row_ids: vec!["4711".into(), "4712".into()],
    };
    let mut fact = SqliteFact::BrokenForeignKeys(Box::new(BrokenForeignKeys { keys: vec![key] }));
    let text = shared(fact.clone());
    assert!(text.contains("customer_id") && !text.contains("471"), "{text}");
    RequiredAnswers::<NoRows>::redact_sample(&mut fact, culprit_sqlite_portable::PROFILE.grammar);
    assert_eq!(serde_json::to_string(&fact).unwrap(), text);
}
