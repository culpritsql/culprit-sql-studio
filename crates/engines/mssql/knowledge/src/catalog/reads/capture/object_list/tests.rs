use super::super::{CatalogRecipe, fixture::known_objects, statements};
use super::*;
use crate::catalog::{
    self,
    check_constraints::reads::CheckConstraints,
    objects::reads::Objects,
    reads::{
        self, columns::Columns, foreign_keys::ForeignKeys, index_operations::IndexOperations, indexes::Indexes,
        partitions::Partitions, statistics::Statistics, tables::Tables, triggers::Triggers,
    },
};
use crate::row::{Val, integer, replace};
use std::collections::BTreeSet;

const QUICK: StreamTime = StreamTime { statement: Duration::from_millis(20), capture: Duration::from_millis(100) };

/// One of the lists, with a row that a server can send for it.
struct Listed {
    name: &'static str,
    objects: ObjectsOf,
    asked: u32,
    row: NativeRow,
    statements: Vec<String>,
}

fn listed<R: CatalogRecipe>(row: NativeRow) -> Listed {
    let statements = statements::<R>(&CollectionBudget::upper_limits());
    let (name, asked) = (std::any::type_name::<R>(), R::layout_sql().len() as u32);
    Listed { name, objects: R::LIST, asked, row, statements }
}

fn tables() -> Listed {
    listed::<Tables>(reads::tables::fixture::row())
}

fn indexes() -> Listed {
    listed::<Indexes>(reads::indexes::fixture::row())
}

fn objects() -> Listed {
    listed::<Objects>(catalog::objects::fixture::row())
}

fn counters() -> Listed {
    listed::<IndexOperations>(reads::index_operations::fixture::row())
}

fn every_list() -> [Listed; 10] {
    [
        tables(),
        indexes(),
        objects(),
        listed::<Statistics>(reads::statistics::fixture::row()),
        listed::<Columns>(reads::columns::fixture::row()),
        listed::<CheckConstraints>(catalog::check_constraints::fixture::row()),
        listed::<ForeignKeys>(reads::foreign_keys::fixture::row()),
        listed::<Triggers>(reads::triggers::fixture::row()),
        listed::<Partitions>(reads::partitions::fixture::row()),
        counters(),
    ]
}

/// One row for each of these tables.
fn rows(read: &Listed, tables: impl Iterator<Item = i64>) -> Vec<NativeRow> {
    tables.map(|table| replace(&read.row, &[(read.objects.number, Val::Int(table))])).collect()
}

fn list(read: &Listed, change: impl Fn(&mut CollectionBudget)) -> ObjectList {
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
    ObjectList::new(read.objects, read.asked, &budget)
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
    for read in &every_list() {
        let mut list = list(read, |_| {});
        let rows = rows(read, -3..4);
        assert_eq!(asked(&list), ("SELECT".to_owned(), vec![1_000, LOWEST]), "{}", read.name);
        assert_eq!(answer(&mut list, &known_objects(&rows)), 0, "nobody saves them");
        assert_eq!(list.complete(QUICK), Some(QUICK.statement));
        assert_eq!(asked(&list), ("Between".to_owned(), vec![10_001, LOWEST, HIGHEST]), "{}", read.name);
        assert_eq!(answer(&mut list, &rows), 7);
        assert_eq!((list.complete(QUICK), list.part()), (None, None), "{}", read.name);
    }
}

/// Every scripted server answers with these rows, whatever the statement asks for. A column that no statement names would
/// be missing only on a real server.
#[test]
fn a_scripted_row_has_only_columns_that_its_statement_names() {
    for read in &every_list() {
        let object = known_objects([&read.row]).remove(0);
        for (row, sql) in [&object, &read.row].into_iter().zip(&read.statements) {
            let named: BTreeSet<_> = sql.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').collect();
            let unknown: Vec<_> = row.columns().map(|(name, _)| name).filter(|name| !named.contains(name)).collect();
            assert!(unknown.is_empty(), "{}: {unknown:?}", read.name);
        }
    }
}

/// The server checks the rights of a login for each row of a view. So a view without a limit of its own is read as a whole
/// for each part: with 2,000 tables, that made a part of the statistics 30 times as expensive.
#[test]
fn a_part_limits_each_view_that_has_rows_about_all_tables() {
    let columns = listed::<Columns>(reads::columns::fixture::row());
    let statistics = listed::<Statistics>(reads::statistics::fixture::row());
    let views: [(Listed, &[&str]); 5] = [
        (tables(), &["o.object_id", "p.object_id", "cp.object_id", "r.object_id"]),
        (indexes(), &["o.object_id", "p.object_id", "cp.object_id", "us.object_id"]),
        (statistics, &["o.object_id"]),
        (columns, &["t.object_id", "c.object_id"]),
        (counters(), &["s.object_id"]),
    ];
    for (read, fields) in views {
        for (kind, compared) in [("between", "BETWEEN CONVERT(int,@P2)"), ("these", "IN(CONVERT(int,@P2)")] {
            let parts: Vec<_> = read.statements.iter().filter(|sql| sql.contains(&format!(" {compared}"))).collect();
            assert!(!parts.is_empty(), "{}: {kind}", read.name);
            for sql in parts {
                for field in fields {
                    // A login without the right to the use of an index gets a statement without that view.
                    let is_asked = *field != "us.object_id" || sql.contains("sys.dm_db_index_usage_stats");
                    assert_eq!(sql.contains(&format!(" {field} {compared}")), is_asked, "{}: {field}", read.name);
                }
            }
        }
    }
    let indexes = indexes().statements;
    let without_use = indexes.iter().filter(|sql| !sql.contains("sys.dm_db_index_usage_stats"));
    assert_eq!(without_use.filter(|sql| sql.contains("sys.dm_db_partition_stats")).count(), 2 * 3, "on each release");
    let probe = indexes.last().unwrap();
    assert!(probe.contains("TOP (1)") && probe.contains("WHERE database_id=DB_ID()"));
}

#[test]
fn many_tables_come_in_parts_and_what_changed_meanwhile_is_read_again_or_named() {
    let read = &tables();
    let mut list = list(read, |_| {});
    let numbered = |tables: std::ops::RangeInclusive<i64>| known_objects(&rows(read, tables));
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

/// Reads the list of a database with so many tables from a server that needs `each` for the rows of one of them. After each
/// statement it has a pause as long as that took.
/// Returns the parts, how many statements there were, when the read had ended and what the list lacks.
fn read_all(read: &Listed, tables: i64, each: Duration) -> (Vec<i64>, u32, Duration, Option<SourcePart>) {
    let numbers = known_objects(&rows(read, 1..=tables));
    let mut list = list(read, |_| {});
    let (mut parts, mut statements, mut now, mut pause) = (vec![], 0, Duration::ZERO, Some(Duration::ZERO));
    while let Some(rest) = pause {
        let (kind, asked) = asked(&list);
        let took = if let ("Between", [_, first, last]) = (kind.as_str(), &asked[..]) {
            parts.push(last - first + 1);
            answer(&mut list, &rows(read, *first..=*last));
            each * (last - first + 1) as u32
        } else {
            let (limit, after) = (asked[0] as usize, asked[1]);
            let behind = numbers.iter().filter(|row| integer(row, "object_id").unwrap() > after).take(limit);
            answer(&mut list, &behind.cloned().collect::<Vec<_>>());
            QUICK.statement
        };
        statements += 1;
        now += rest + took;
        pause = list.complete(StreamTime { statement: took, capture: now });
    }
    (parts, statements, now, list.part())
}

/// The widest rows of more tables take an overloaded server longer than half a second. Only the counters of the indexes cost
/// the same for any number of tables.
#[test]
fn however_quick_the_server_is_one_statement_is_about_200_tables_or_about_the_counters_of_500() {
    for (read, parts) in [(tables(), vec![50, 200, 200, 200, 200, 200, 150]), (counters(), vec![50, 200, 500, 450])] {
        assert_eq!(read_all(&read, 1_200, Duration::from_micros(100)).0, parts, "{}", read.name);
    }
}

/// The budget of a list is 110 statements and 15 seconds.
#[test]
fn ten_thousand_tables_fit_into_the_budget_and_a_slow_server_ends_the_list_in_time() {
    let (parts, statements, took, part) = read_all(&tables(), 10_000, Duration::from_micros(300));
    assert_eq!((parts.len(), statements, part), (51, 55, None));
    assert!(took < Duration::from_secs(11), "{took:?}");

    let (parts, _, took, part) = read_all(&tables(), 10_000, Duration::from_millis(2));
    let (read, stopped) = (parts.iter().sum::<i64>() as u64, CollectionStop::TimedOut);
    assert_eq!(part, Some(SourcePart::Tables(ListedTables::First { read, of: 10_000, stopped })));
    assert!(read > 3_000 && took < Duration::from_secs(15), "{read} in {took:?}");
}

#[test]
fn a_cut_list_says_how_far_it_came_in_tables_or_that_most_of_its_rows_are_none() {
    let first =
        |read, of| Some(SourcePart::Tables(ListedTables::First { read, of, stopped: CollectionStop::RowLimit }));
    for (read, part) in [(&indexes(), first(3, 5)), (&objects(), Some(SourcePart::FirstRows { of: Some(5) }))] {
        let mut list = list(read, |budget| budget.max_snapshot_rows = 3);
        let rows = rows(read, 1..6);
        answer(&mut list, &known_objects(&rows));
        list.complete(QUICK).unwrap();
        assert_eq!(asked(&list).1[0], 4, "one row more than there is a place for");
        assert_eq!(answer(&mut list, &rows[..4]), 3);
        assert_eq!((list.complete(QUICK), list.part()), (None, part), "{}", read.name);
    }
}

/// The server sends the boundaries of a table in any order, so nobody knows which ones a cut table has.
#[test]
fn a_table_that_was_cut_is_not_among_those_that_were_read() {
    let read = &listed::<Partitions>(reads::partitions::fixture::row());
    let boundary = |table, id| {
        replace(&read.row, &[("object_id", Val::Int(table)), ("fanout", Val::Int(4)), ("boundary_id", Val::Int(id))])
    };
    let rows = [(1, 3), (1, 1), (1, 2), (2, 2), (2, 3), (2, 1)].map(|(table, id)| boundary(table, id));
    let first = |stopped| Some(SourcePart::Tables(ListedTables::First { read: 1, of: 2, stopped }));
    let mut by_rows = list(read, |budget| budget.max_snapshot_rows = 4);
    answer(&mut by_rows, &known_objects(&rows));
    by_rows.complete(QUICK).unwrap();
    assert_eq!(answer(&mut by_rows, &rows[..5]), 4);
    assert_eq!((by_rows.complete(QUICK), by_rows.part()), (None, first(CollectionStop::RowLimit)));
    let mut by_bytes = list(read, |budget| budget.total_bytes = 4 * 2_000);
    answer(&mut by_bytes, &known_objects(&rows));
    by_bytes.complete(QUICK).unwrap();
    let room = 2_000 - crate::capture_room::EXPORT_BYTES;
    let kept = rows.iter().filter(|row| by_bytes.is_catalog_row(row).unwrap() && by_bytes.keep(room).unwrap()).count();
    assert_eq!((kept, by_bytes.complete(QUICK), by_bytes.part()), (4, None, first(CollectionStop::ByteLimit)));
    // A finding about the last partition needs a policy that says how to read the boundaries.
    assert!(crate::own_policies::ENGINE.policies.partitions.is_none());
}

/// The file would refuse the page and with it the whole capture.
#[test]
fn a_list_ends_in_order_before_the_file_has_no_room_for_a_row_or_a_page() {
    let read = &tables();
    let begun = || {
        let mut list = list(read, |budget| budget.total_bytes = 3 * 2_000);
        answer(&mut list, &known_objects(&rows(read, 1..6)));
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

/// The tables and the indexes ask which columns there are, and the indexes also whether the server shows their use.
#[test]
fn what_a_read_asks_before_its_rows_counts_as_statements_too() {
    let only_rows = AUTHORITY_AND_RECHECK + 4 * QUERIES_OF_A_STATEMENT;
    for (read, before) in [(&objects(), 0), (&tables(), 1), (&indexes(), 2)] {
        assert_eq!(read.asked, before, "{}", read.name);
    }
    for (read, queries, first_part_fits) in [
        (&objects(), only_rows, true),
        (&tables(), only_rows, false),
        (&tables(), only_rows + 1, true),
        (&indexes(), only_rows + 1, false),
        (&indexes(), only_rows + 2, true),
    ] {
        let mut list = list(read, |budget| budget.max_queries = queries);
        let tables = known_objects(&rows(read, 1..=120));
        answer(&mut list, &tables);
        assert_eq!(list.complete(QUICK).is_some(), first_part_fits, "{} with {queries} queries", read.name);
        if !first_part_fits {
            assert!(matches!(
                list.part(),
                Some(SourcePart::Tables(ListedTables::First { read: 0, of: 120, stopped: CollectionStop::QueryLimit }))
            ));
        }
    }
}
