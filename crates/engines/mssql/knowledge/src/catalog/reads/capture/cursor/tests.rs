use super::*;
use crate::capture_room::EXPORT_BYTES;
use crate::row::Val;

const QUICK: Duration = Duration::from_millis(20);
const PLENTY: Duration = Duration::from_secs(9);

fn budget(max_rows: u32) -> CollectionBudget {
    CollectionBudget {
        max_snapshot_rows: max_rows,
        max_queries: MAX_QUERIES,
        statement_timeout_ms: 1_000,
        max_pages: 64,
        page_rows: 250,
        ..CollectionBudget::default()
    }
}

fn cursor(read: CatalogRead, max_rows: u32) -> CatalogCursor {
    CatalogCursor::new(read, None, &budget(max_rows)).unwrap()
}

fn index(object: i64, id: i64) -> NativeRow {
    NativeRow::of(&[("object_id", Val::Int(object)), ("index_id", Val::Int(id))])
}

fn tables(objects: impl Iterator<Item = i64>) -> Vec<NativeRow> {
    objects.map(|object| NativeRow::of(&[("object_id", Val::Int(object))])).collect()
}

fn parameters(cursor: &CatalogCursor) -> Vec<SqlParameter> {
    cursor.statement(String::new()).unwrap().parameters
}

/// Hands over the rows of a statement and returns how many of them are kept.
fn observe(cursor: &mut CatalogCursor, rows: &[NativeRow]) -> Result<usize> {
    let mut kept = 0;
    for row in rows {
        if !cursor.has_room() {
            break;
        }
        kept += usize::from(cursor.keep(row, 100)?);
    }
    Ok(kept)
}

#[test]
fn a_full_capture_asks_for_one_more_row_and_leaves_it_to_the_next_one() {
    let last = FIRST_PAGE_ROWS as i64;
    let full = || {
        let mut cursor = cursor(CatalogRead::Indexes, FIRST_PAGE_ROWS as u32);
        let rows: Vec<_> = (1..=last).map(|id| index(50, id)).collect();
        assert_eq!(observe(&mut cursor, &rows).unwrap(), FIRST_PAGE_ROWS);
        assert!(cursor.advance(QUICK, PLENTY));
        assert_eq!(parameters(&cursor), [1, 50, last].map(SqlParameter::Integer));
        cursor
    };
    let mut whole = full();
    assert!(!whole.advance(QUICK, PLENTY));
    assert!(!whole.is_cut_short(), "nothing came after the last row that had room");
    let mut cut = full();
    assert_eq!(observe(&mut cut, &[index(55, 1)]).unwrap(), 0);
    assert!(!cut.advance(QUICK, PLENTY));
    assert!(cut.is_cut_short());
    assert_eq!(parameters(&cut), [1, 50, last].map(SqlParameter::Integer));
}

#[test]
fn a_repeated_key_and_a_row_too_many_are_refused() {
    let mut twice = cursor(CatalogRead::Indexes, 100);
    observe(&mut twice, &[index(50, 1)]).unwrap();
    assert!(observe(&mut twice, &[index(50, 1)]).is_err());
    let mut tables_read = cursor(CatalogRead::Tables, 100);
    observe(&mut tables_read, &tables(1..51)).unwrap();
    assert!(observe(&mut tables_read, &tables(51..52)).is_err(), "the statement asked for 50 rows");
}

/// The file would refuse the page and with it the whole capture.
#[test]
fn a_capture_ends_in_order_before_the_file_has_no_room_for_a_row_or_a_page() {
    let small = CollectionBudget { total_bytes: 3 * 2_000, ..budget(10_000) };
    let mut cursor = CatalogCursor::new(CatalogRead::Tables, None, &small).unwrap();
    let rows = tables(1..5);
    assert_eq!(rows.iter().filter(|row| cursor.keep(row, 2_000 - EXPORT_BYTES).unwrap()).count(), 3);
    assert!(cursor.is_cut_short());
    let mut cursor = CatalogCursor::new(CatalogRead::Tables, None, &small).unwrap();
    assert!(cursor.keep(&rows[0], 6_000).is_err(), "without a single row there is no place to go on from");
    for (max_pages, rows) in [(64, 10_000), (32, 4_750), (13, 250), (1, 250)] {
        assert_eq!(kept_rows(&CollectionBudget { max_pages, ..budget(10_000) }), rows);
    }
}

#[test]
fn a_table_page_starts_at_the_lowest_id_and_goes_on_after_the_last_one() {
    let (lowest, highest) = (i64::from(i32::MIN), i64::from(i32::MAX));
    let mut cursor = cursor(CatalogRead::Tables, 10_000);
    assert_eq!(parameters(&cursor), [50, lowest].map(SqlParameter::Integer));
    observe(&mut cursor, &tables(lowest..lowest + 50)).unwrap();
    assert!(cursor.advance(QUICK, PLENTY));
    assert_eq!(parameters(&cursor), [200, lowest + 50].map(SqlParameter::Integer));
    assert!(cursor.keep(&tables(lowest..lowest + 1)[0], 100).is_err(), "a table can't come twice");
    observe(&mut cursor, &tables(highest - 198..highest + 1)).unwrap();
    assert!(!cursor.advance(QUICK, PLENTY), "there is no ID after the highest one");
    assert!(!cursor.is_cut_short());
}

#[test]
fn a_page_follows_from_the_time_that_the_one_before_took() {
    let limit = Duration::from_secs(1);
    let next = |rows, took| next_page(rows, Duration::from_millis(took), limit);
    assert_eq!([0, 62, 125, 250, 500, 501, 990].map(|took| next(50, took).unwrap()), [200, 200, 100, 50, 50, 25, 25]);
    assert_eq!((next(800, 10), next(1_000, 10)), (Some(1_000), Some(1_000)));
    assert_eq!((next(11, 900), next(10, 500), next(10, 501)), (Some(10), Some(10), None));
}

/// Reads one page after another, each in the given time, and returns how many pages and tables that were.
fn read_all(mut cursor: CatalogCursor, took: Duration, left: Duration) -> (u32, usize, bool) {
    let (mut pages, mut read) = (1, 0);
    loop {
        let rows = tables((read as i64 + 1..).take(cursor.limit));
        read += observe(&mut cursor, &rows).unwrap();
        if !cursor.advance(took, left) {
            return (pages, read, !cursor.is_cut_short());
        }
        pages += 1;
    }
}

#[test]
fn a_catalog_that_reaches_a_limit_ends_in_order_and_says_that_it_is_not_whole() {
    let tables = |max_queries| {
        CatalogCursor::new(CatalogRead::Tables, None, &CollectionBudget { max_queries, ..budget(10_000) }).unwrap()
    };
    assert_eq!(read_all(tables(MAX_QUERIES), QUICK, PLENTY), (12, 10_000, false));
    assert_eq!(read_all(tables(MAX_QUERIES), QUICK, Duration::from_millis(1_900)), (1, 50, false));
    assert_eq!(read_all(tables(MAX_QUERIES), Duration::from_millis(400), PLENTY), (12, 600, false));
    assert_eq!(read_all(tables(17), QUICK, PLENTY), (3, 1_050, false));
    assert_eq!(read_all(tables(4), QUICK, PLENTY), (1, 50, false));
    // Smaller pages don't help this server: 50, 25, 12 and 10 tables, and then it stops before one runs out of time.
    assert_eq!(read_all(tables(MAX_QUERIES), Duration::from_millis(900), PLENTY), (4, 97, false));
}

#[test]
fn a_capture_goes_on_behind_the_last_row_of_the_one_before_and_says_which_part_it_has() {
    let part = |after: Option<&[i32]>, through: Option<&[i32]>| {
        Some(CatalogPart { after: after.map(<[i32]>::to_vec), through: through.map(<[i32]>::to_vec) })
    };
    let boundary = |index, boundary| {
        NativeRow::of(&[("object_id", Val::Int(-7)), ("index_id", Val::Int(index)), ("boundary_id", boundary)])
    };
    // The first index has a partition function without a boundary.
    let rows = [boundary(1, Val::Null), boundary(2, Val::Int(1)), boundary(2, Val::Int(2))];
    let mut first = cursor(CatalogRead::Partitions, 2);
    assert_eq!(parameters(&first), [3, i64::from(i32::MIN), 0, 0].map(SqlParameter::Integer));
    assert_eq!(observe(&mut first, &rows).unwrap(), 2);
    assert!(!first.advance(QUICK, PLENTY));
    assert_eq!(first.part(), part(None, Some(&[-7, 2, 1])));

    let next = |after: &[i32], read| CatalogCursor::new(read, Some(after.to_vec()), &budget(2));
    let mut last = next(&[-7, 2, 1], CatalogRead::Partitions).unwrap();
    assert_eq!(parameters(&last), [3, -7, 2, 1].map(SqlParameter::Integer));
    assert!(last.keep(&rows[1], 100).is_err(), "the capture before has this row");
    assert_eq!(observe(&mut last, &rows[2..]).unwrap(), 1);
    assert!(!last.advance(QUICK, PLENTY));
    assert_eq!(last.part(), part(Some(&[-7, 2, 1]), None));

    let mut whole = cursor(CatalogRead::Partitions, 3);
    observe(&mut whole, &rows).unwrap();
    assert!(!whole.advance(QUICK, PLENTY));
    assert_eq!(whole.part(), None);

    // Views, tables and procedures have one statement, which names the first ID that it wants.
    assert_eq!(parameters(&next(&[-7], CatalogRead::Objects).unwrap()), [3, -6].map(SqlParameter::Integer));
    assert!(next(&[-7, 2], CatalogRead::Objects).is_err());
    assert!(next(&[-7], CatalogRead::IndexOperations).is_err(), "the server doesn't sort the operation counters");
}

/// The configuration may lower the limit of a catalog, but the files that Culprit ships don't.
#[test]
fn the_shipped_configurations_and_the_documentation_name_the_limit_that_a_catalog_has() {
    const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../..");
    let read = |path: &str| std::fs::read_to_string(format!("{ROOT}/{path}")).unwrap();
    let example: serde_json::Value = serde_json::from_str(&read("deploy/collector/config.example.json")).unwrap();
    let shipped: CollectionBudget = serde_json::from_value(example["monitoring"]["budget"].clone()).unwrap();
    let tables = crate::capture_recipes::DECLARED.iter().find(|read| read.id == "mssql.tables").unwrap();
    let crate::capture_recipes::CaptureLimit::Source(bounded) = tables.limit else { panic!("a source limit") };
    let limit = bounded(&CollectionBudget::upper_limits());
    assert_eq!(kept_rows(&bounded(&shipped)), limit.max_snapshot_rows);
    assert!(read("docs/collector.md").contains("A capture has at most 10,000 rows, 12 pages and 10 seconds."));
    assert_eq!((limit.max_snapshot_rows, MAX_PAGES), (10_000, 12));
    let values = read("deploy/helm/culprit-collector/values.yaml");
    assert!(values.contains("max_snapshot_rows: 10000\n") && values.contains("max_pages: 64\n"));
}
