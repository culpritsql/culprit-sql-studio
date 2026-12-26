//! How a scan lends an engine its own facts.
use crate::{NativeIndexFacts, NativeTableFacts, Observation, SnapshotDraft};
use culprit_model::MeasurementScope;
use culprit_mssql::catalog::projection::{MssqlIndexExt, MssqlTableExt};
use culprit_mysql_knowledge::facts::rows::FactIn;
use culprit_protocol::own_scan::{LendsCatalog, Place, ScanFacts, ScanMeasures};
use culprit_sqlite_knowledge::{evidence::SqliteFact, file::SqliteFileHealth};
use culprit_yugabyte_knowledge::catalog_scan::{DocdbIndex, DocdbTable};

fn is_health(fact: &SqliteFact) -> bool {
    matches!(fact, SqliteFact::FileHealth(_))
}

const HEALTH: Place<'static, SqliteFact> = Place::Own(&is_health);

fn health(bytes: f64) -> SqliteFact {
    SqliteFact::FileHealth(Box::new(SqliteFileHealth { wal_bytes: Some(bytes), before: None }))
}

/// A scan of SQLite without its file's health.
fn scan() -> SnapshotDraft {
    let mut scan: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/sqlite-demo.json")).unwrap();
    scan.fill(HEALTH, None).unwrap();
    scan
}

#[test]
fn a_place_holds_one_fact_and_a_later_one_replaces_it() {
    let mut scan = scan();
    let others = scan.observations.clone();
    assert_eq!(scan.place(HEALTH).unwrap(), None);
    scan.fill(HEALTH, Some(health(256.0))).unwrap();
    scan.fill(HEALTH, Some(health(512.0))).unwrap();
    assert_eq!(scan.place(HEALTH).unwrap(), Some(&health(512.0)));
    *scan.place_mut(HEALTH).unwrap().unwrap() = health(1024.0);
    assert_eq!(scan.place(HEALTH).unwrap(), Some(&health(1024.0)));
    assert_eq!(scan.observations.len(), others.len() + 1);
    assert!(scan.checked_pair().is_ok());
    scan.fill(HEALTH, None).unwrap();
    assert_eq!(scan.observations, others);
}

#[test]
fn a_place_lends_nothing_that_is_doubled_or_claims_another_read() {
    let mut scan = scan();
    scan.fill(HEALTH, Some(health(256.0))).unwrap();
    let mut relabelled = scan.clone();
    relabelled.observations.last_mut().unwrap().source = "unrelated".into();
    assert!(ScanFacts::<SqliteFact>::place(&relabelled, HEALTH).is_err());
    assert!(ScanFacts::<SqliteFact>::place_mut(&mut relabelled, HEALTH).is_err());
    let again = scan.observations.last().unwrap().clone();
    scan.observations.push(again);
    assert!(scan.place(HEALTH).is_err());
    assert!(scan.place_mut(HEALTH).is_err());
}

#[test]
fn an_engine_neither_sees_nor_writes_into_another_engines_scan() {
    let mut scan = scan();
    scan.fill(HEALTH, Some(health(256.0))).unwrap();
    let before = scan.observations.clone();
    assert_eq!(ScanFacts::<SqliteFact>::facts(&scan).filter(|fact| is_health(fact)).count(), 1);
    assert_eq!(ScanFacts::<FactIn<Observation>>::facts(&scan).count(), 0);
    let any = |_: &FactIn<Observation>| true;
    assert!(ScanFacts::<FactIn<Observation>>::place(&scan, Place::Own(&any)).unwrap().is_none());
    assert!(ScanFacts::<FactIn<Observation>>::fill(&mut scan, Place::Own(&any), None).is_err());
    ScanFacts::<FactIn<Observation>>::remove(&mut scan, &any);
    assert_eq!(scan.observations, before);
}

#[test]
fn a_fact_is_added_at_the_end_and_only_the_unwanted_ones_leave() {
    let mut scan = scan();
    let others = scan.observations.clone();
    ScanFacts::<SqliteFact>::add(&mut scan, "wal_file", MeasurementScope::Database, health(256.0));
    let added: &Observation = scan.observations.last().unwrap();
    assert_eq!((added.source.as_str(), added.scope), ("wal_file", MeasurementScope::Database));
    scan.remove(&is_health);
    assert_eq!(scan.observations, others);
}

#[test]
fn a_scan_lends_a_table_or_an_index_only_to_the_engine_that_kept_something_on_it() {
    let mut scan: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/yugabyte-demo.json")).unwrap();
    scan.tables.iter_mut().for_each(|table| table.native = None);
    scan.indexes.iter_mut().for_each(|index| index.native = None);
    scan.tables[1].native = Some(NativeTableFacts::Yugabyte(Default::default()));
    scan.indexes[2].native = Some(NativeIndexFacts::Yugabyte(Default::default()));
    let tables: Vec<_> = LendsCatalog::<DocdbTable, DocdbIndex>::tables(&scan).map(|(table, _)| &table.name).collect();
    let indexes: Vec<_> =
        LendsCatalog::<DocdbTable, DocdbIndex>::indexes(&scan).map(|(index, _)| &index.name).collect();
    assert_eq!((tables, indexes), (vec![&scan.tables[1].name], vec![&scan.indexes[2].name]));
    assert_eq!(LendsCatalog::<MssqlTableExt, MssqlIndexExt>::tables(&scan).count(), 0);
    assert_eq!(LendsCatalog::<MssqlTableExt, MssqlIndexExt>::indexes(&scan).count(), 0);
}

#[test]
fn a_scan_that_read_no_counters_lends_none() {
    let mut scan = scan();
    scan.pressure = None;
    assert!(ScanMeasures::counters(&scan).is_empty());
    let point = culprit_mssql::test_support::counter_ratios::sample();
    scan.pressure.get_or_insert_default().native.resource_counters = Some(vec![point.clone()]);
    assert_eq!(ScanMeasures::counters(&scan), [point]);
}
