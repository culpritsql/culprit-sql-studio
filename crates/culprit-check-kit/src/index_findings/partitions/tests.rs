use super::*;
use crate::test_support::{ScanFixture, profile::PROFILE};

/// The tables of a scan, each with the one that it's a partition of.
fn tables(partitions: &[(&str, Option<&str>)]) -> Vec<TableStat> {
    let table = |scan: ScanFixture, (name, above): &(&str, Option<&str>)| {
        scan.table(name, |table| table.partition_of = above.map(|above| format!("app.{above}")))
    };
    let mut tables = Vec::new();
    let _ = partitions.iter().fold(ScanFixture::healthy(), table).with(|fields| tables.clone_from(&fields.tables));
    tables
}

fn found(tables: &[TableStat], table: &str) -> Vec<(String, Option<usize>)> {
    let partitions = partitions_of(tables.iter(), "app", table);
    partitions.iter().map(|partition| (partition.row.name.clone(), partition.below)).collect()
}

/// The index of a partition is attached to the one above it, so that one has to exist first.
#[test]
fn a_partition_comes_before_its_own() {
    let tables = tables(&[
        ("day_1a", Some("day_1")),
        ("events", None),
        ("other", None),
        ("day_1", Some("events")),
        ("day_2", Some("events")),
        ("other_1", Some("other")),
    ]);
    let place = |name: &str, above| (name.to_owned(), above);
    assert_eq!(found(&tables, "events"), [place("day_1", None), place("day_2", None), place("day_1a", Some(0))]);
    assert_eq!(found(&tables, "day_1"), [place("day_1a", None)]);
    assert!(found(&tables, "day_2").is_empty());
}

/// No server says that. A file that somebody changed can.
#[test]
fn a_table_that_is_its_own_partition_ends_the_search() {
    let tables = tables(&[("a", Some("b")), ("b", Some("a"))]);
    assert_eq!(found(&tables, "a").len(), 2);
}

#[test]
fn every_part_has_a_name_of_its_own() {
    let long = "p".repeat(60);
    let names = [format!("{long}1"), format!("{long}2"), "day".to_owned()];
    let tables = tables(&names.each_ref().map(|name| (name.as_str(), Some("events"))));
    let partitions = partitions_of(tables.iter(), "app", "events");
    let whole = super::super::generated_name(&PROFILE, "day", &["id".into()]);
    let parts = parts(&partitions, &whole, &["id".into()], &PROFILE);
    let given: HashSet<&str> = parts.iter().map(|part| part.name.as_str()).chain([whole.as_str()]).collect();
    assert_eq!(given.len(), 4, "{given:?}");
    assert!(given.iter().all(|name| name.len() < 64), "{given:?}");
    assert_eq!(parts[2].name, format!("{whole}_2"));
}
