use culprit_check_kit::test_support::ScanFixture;

use super::*;

#[test]
fn advice_leaves_out_partitions_and_names_two_tables_share() {
    let fixture = ScanFixture::healthy()
        .table("orders", |_| {})
        .table("orders_2026", |table| table.partition_of = Some("app.orders".into()))
        .table("Items", |_| {})
        .table("items", |_| {})
        .admit();
    let tables = ObservedTables::new(&fixture.base().fields().tables);
    let names: Vec<_> = tables.roots().map(|table| table.name.as_str()).collect();
    assert_eq!(names, ["orders"]);
}
