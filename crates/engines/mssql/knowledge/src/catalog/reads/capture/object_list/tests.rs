use super::super::fixture::known_objects;
use super::*;
use crate::row::{Val, replace};
use std::collections::BTreeSet;

const LISTS: [CatalogRead; 9] = [
    CatalogRead::Tables,
    CatalogRead::Indexes,
    CatalogRead::Statistics,
    CatalogRead::Columns,
    CatalogRead::CheckConstraints,
    CatalogRead::ForeignKeys,
    CatalogRead::Objects,
    CatalogRead::Triggers,
    CatalogRead::Partitions,
];
const QUICK: StreamTime = StreamTime { statement: Duration::from_millis(20), capture: Duration::from_millis(100) };

fn a_row(read: CatalogRead) -> NativeRow {
    match read {
        CatalogRead::Tables => crate::catalog::reads::tables::fixture::row(),
        CatalogRead::Indexes => crate::catalog::reads::indexes::fixture::row(),
        CatalogRead::Statistics => crate::catalog::reads::statistics::fixture::row(),
        CatalogRead::Columns => crate::catalog::reads::columns::fixture::row(),
        CatalogRead::CheckConstraints => crate::catalog::check_constraints::fixture::row(),
        CatalogRead::ForeignKeys => crate::catalog::reads::foreign_keys::fixture::row(),
        CatalogRead::Objects => crate::catalog::objects::fixture::row(),
        CatalogRead::Triggers => crate::catalog::reads::triggers::fixture::row(),
        CatalogRead::Partitions => crate::catalog::reads::partitions::fixture::row(),
        CatalogRead::IndexOperations => crate::catalog::reads::index_operations::fixture::row(),
    }
}

/// One row for each of these tables.
fn rows(read: CatalogRead, tables: impl Iterator<Item = i64>) -> Vec<NativeRow> {
    let number = Owner::of(read).unwrap().number;
    tables.map(|table| replace(&a_row(read), &[(number, Val::Int(table))])).collect()
}

fn list(read: CatalogRead, change: impl Fn(&mut CollectionBudget)) -> ObjectList {
    let mut budget = CollectionBudget {
        max_queries: MAX_QUERIES,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 15_000,
        max_snapshot_rows: 10_000,
        page_rows: 250,
        max_pages: 400,
        ..CollectionBudget::default()
    };
    change(&mut budget);
    ObjectList::new(read, &budget).unwrap()
}

/// What the list asks for next: the first word tells the kind of statement.
fn asked(list: &ObjectList) -> (String, Vec<i64>) {
    let query = list.statement(|window| format!("{window:?}")).unwrap();
    let numbers = query.parameters.iter().map(|parameter| match parameter {
        SqlParameter::Integer(number) => *number,
        _ => panic!("a number"),
    });
    (query.sql.split(' ').next().unwrap().to_owned(), numbers.collect())
}

/// Hands over the rows of a statement and returns how many of them are kept.
fn answer(list: &mut ObjectList, rows: &[NativeRow]) -> usize {
    rows.iter().filter(|row| list.is_catalog_row(row).unwrap() && list.keep(100).unwrap()).count()
}

const LOWEST: i64 = i32::MIN as i64;
const HIGHEST: i64 = i32::MAX as i64;

#[test]
fn every_list_finds_the_object_of_its_rows_and_a_few_objects_need_two_statements() {
    for read in LISTS {
        let mut list = list(read, |_| {});
        let rows = rows(read, -3..4);
        assert_eq!(asked(&list), ("SELECT".to_owned(), vec![1_000, LOWEST]), "{read:?}");
        assert_eq!(answer(&mut list, &known_objects(read, &rows).unwrap()), 0, "nobody saves them");
        assert_eq!(list.complete(QUICK), Some(QUICK.statement));
        assert_eq!(asked(&list), ("Between".to_owned(), vec![10_001, LOWEST, HIGHEST]), "{read:?}");
        assert_eq!(answer(&mut list, &rows), 7);
        assert_eq!((list.complete(QUICK), list.part()), (None, None), "{read:?}");
    }
    assert!(ObjectList::new(CatalogRead::IndexOperations, &CollectionBudget::default()).is_none());
}

/// Every scripted server answers with these rows, whatever the statement asks for. A column that no statement names would
/// be missing only on a real server.
#[test]
fn a_scripted_row_has_only_columns_that_its_statement_names() {
    for read in LISTS {
        let row = a_row(read);
        let object = known_objects(read, [&row]).unwrap().remove(0);
        let statements = crate::safety::streams::catalog(read, &CollectionBudget::upper_limits());
        for (row, sql) in [object, row].iter().zip(&statements) {
            let named: BTreeSet<_> = sql.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').collect();
            let unknown: Vec<_> = row.columns().map(|(name, _)| name).filter(|name| !named.contains(name)).collect();
            assert!(unknown.is_empty(), "{read:?}: {unknown:?}");
        }
    }
}

/// The server checks the rights of a login for each row of a view. So a view without a limit of its own is read as a whole
/// for each part: with 2,000 tables, that made a part of the statistics 30 times as expensive.
#[test]
fn a_part_limits_each_view_that_has_rows_about_all_tables() {
    let views: [(CatalogRead, &[&str]); 4] = [
        (CatalogRead::Tables, &["object_id", "t.object_id"]),
        (CatalogRead::Indexes, &["object_id", "i.object_id", "o.object_id", "native_table.object_id", "us.object_id"]),
        (CatalogRead::Statistics, &["t.object_id", "st.object_id"]),
        (CatalogRead::Columns, &["t.object_id", "c.object_id"]),
    ];
    for (read, views) in views {
        let statements = crate::safety::streams::catalog(read, &CollectionBudget::upper_limits());
        let assert_window = |between: &str, these: &str, fields: &[&str]| {
            for field in fields {
                assert!(between.contains(&format!(" {field} BETWEEN CONVERT(int,@P2)")), "{read:?}: {field}");
                assert!(these.contains(&format!(" {field} IN(CONVERT(int,@P2)")), "{read:?}: {field}");
            }
        };
        match (read, statements.as_slice()) {
            (CatalogRead::Indexes, [_, between, use_denied, these, other_denied, probe]) => {
                assert_window(between, these, views);
                assert_window(
                    use_denied,
                    other_denied,
                    &["object_id", "i.object_id", "o.object_id", "native_table.object_id"],
                );
                for limited in [use_denied, other_denied] {
                    assert!(limited.contains("sys.dm_db_partition_stats"));
                    assert!(!limited.contains("sys.dm_db_index_usage_stats"));
                }
                assert!(probe.contains("TOP (1)"));
                assert!(probe.contains("WHERE database_id=DB_ID()"));
            }
            (_, [_, between, these]) => assert_window(between, these, views),
            _ => panic!("{read:?}: {}", statements.len()),
        }
    }
}

#[test]
fn many_tables_come_in_parts_and_what_changed_meanwhile_is_read_again_or_named() {
    let read = CatalogRead::Tables;
    let mut list = list(read, |_| {});
    let numbered = |tables: std::ops::RangeInclusive<i64>| known_objects(read, &rows(read, tables)).unwrap();
    answer(&mut list, &numbered(1..=120));
    list.complete(QUICK).unwrap();
    let mut parts = Vec::new();
    while let ("Between", [_, first, last]) = (asked(&list).0.as_str(), asked(&list).1.as_slice()) {
        parts.push((*first, *last));
        answer(&mut list, &rows(read, *first..=*last));
        list.complete(QUICK).unwrap();
    }
    assert_eq!(parts, [(1, 50), (51, 120)], "a quick answer lets the next part be larger");
    // Table 7 is gone, and table 121 is new.
    let mut now = numbered(1..=121);
    now.remove(6);
    answer(&mut list, &now);
    list.complete(QUICK).unwrap();
    let (kind, numbers) = asked(&list);
    assert_eq!((kind.as_str(), numbers.len()), ("These", 1 + NEW_PART), "the same statement for any number of tables");
    assert!(numbers[1..].iter().all(|number| *number == 121));
    answer(&mut list, &rows(read, 121..=121));
    assert_eq!(list.complete(QUICK), None);
    let gone = vec!["7".to_owned()];
    assert_eq!(list.part(), Some(SourcePart::Tables(ListedTables::Without { gone })));
}

#[test]
fn a_cut_list_says_how_far_it_came_in_tables_or_that_most_of_its_rows_are_none() {
    let first =
        |read, of| Some(SourcePart::Tables(ListedTables::First { read, of, stopped: CollectionStop::RowLimit }));
    for (read, part) in
        [(CatalogRead::Indexes, first(3, 5)), (CatalogRead::Objects, Some(SourcePart::FirstRows { of: Some(5) }))]
    {
        let mut list = list(read, |budget| budget.max_snapshot_rows = 3);
        let rows = rows(read, 1..6);
        answer(&mut list, &known_objects(read, &rows).unwrap());
        list.complete(QUICK).unwrap();
        assert_eq!(asked(&list).1[0], 4, "one row more than there is a place for");
        assert_eq!(answer(&mut list, &rows[..4]), 3);
        assert_eq!((list.complete(QUICK), list.part()), (None, part), "{read:?}");
    }
}

/// The file would refuse the page and with it the whole capture.
#[test]
fn a_list_ends_in_order_before_the_file_has_no_room_for_a_row_or_a_page() {
    let read = CatalogRead::Tables;
    let begun = || {
        let mut list = list(read, |budget| budget.total_bytes = 3 * 2_000);
        answer(&mut list, &known_objects(read, &rows(read, 1..6)).unwrap());
        list.complete(QUICK).unwrap();
        list
    };
    let (mut list, room) = (begun(), 2_000 - crate::capture_room::EXPORT_BYTES);
    let kept =
        rows(read, 1..6).iter().filter(|row| list.is_catalog_row(row).unwrap() && list.keep(room).unwrap()).count();
    assert_eq!((kept, list.complete(QUICK)), (3, None));
    let stopped = CollectionStop::ByteLimit;
    assert_eq!(list.part(), Some(SourcePart::Tables(ListedTables::First { read: 3, of: 5, stopped })));
    let mut without_any = begun();
    assert!(without_any.is_catalog_row(&rows(read, 1..2)[0]).unwrap());
    assert!(without_any.keep(6_000).is_err(), "not even one row");
    let budget = CollectionBudget { max_snapshot_rows: 100_000, page_rows: 250, ..CollectionBudget::default() };
    for (max_pages, rows) in [(400, 100_000), (32, 8_000), (1, 250)] {
        assert_eq!(kept_rows(&CollectionBudget { max_pages, ..budget.clone() }), rows);
    }
}

#[test]
fn only_indexes_need_a_statement_for_usage_visibility_before_listing_rows() {
    let without_probe = AUTHORITY_AND_RECHECK + 4 * QUERIES_OF_A_STATEMENT;
    for (read, queries, first_part_fits) in [
        (CatalogRead::Tables, without_probe, true),
        (CatalogRead::Indexes, without_probe, false),
        (CatalogRead::Indexes, without_probe + 1, true),
    ] {
        let mut list = list(read, |budget| budget.max_queries = queries);
        let tables = known_objects(read, &rows(read, 1..=120)).unwrap();
        answer(&mut list, &tables);
        assert_eq!(list.complete(QUICK).is_some(), first_part_fits, "{read:?} with {queries} queries");
        if !first_part_fits {
            assert!(matches!(
                list.part(),
                Some(SourcePart::Tables(ListedTables::First { read: 0, of: 120, stopped: CollectionStop::QueryLimit }))
            ));
        }
    }
}
