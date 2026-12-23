use super::*;
use crate::row::Val;

const QUICK: Duration = Duration::from_millis(20);
const PLENTY: Duration = Duration::from_secs(9);

fn budget(max_rows: u32) -> CollectionBudget {
    CollectionBudget {
        max_snapshot_rows: max_rows,
        max_queries: MAX_QUERIES,
        statement_timeout_ms: 1_000,
        ..CollectionBudget::default()
    }
}

fn cursor(read: CatalogRead, max_rows: u32) -> CatalogCursor {
    CatalogCursor::new(read, &budget(max_rows))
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

#[test]
fn an_exact_boundary_requires_one_overflow_witness_and_rejects_a_repeated_key() {
    let mut cursor = cursor(CatalogRead::Indexes, FIRST_PAGE_ROWS as u32);
    let last = FIRST_PAGE_ROWS as i64;
    let rows: Vec<_> = (1..=last).map(|id| index(50, id)).collect();
    cursor.observe(&rows).unwrap();
    assert!(cursor.advance(QUICK, PLENTY));
    assert_eq!(parameters(&cursor), [1, 50, last].map(SqlParameter::Integer));
    assert!(cursor.observe(&[index(50, last)]).is_err());
    cursor.observe(&[index(55, 1)]).unwrap();
    assert!(!cursor.advance(QUICK, PLENTY));
}

#[test]
fn a_table_page_starts_at_the_lowest_id_and_goes_on_after_the_last_one() {
    let (lowest, highest) = (i64::from(i32::MIN), i64::from(i32::MAX));
    let mut cursor = cursor(CatalogRead::Tables, 10_000);
    assert_eq!(parameters(&cursor), [50, lowest].map(SqlParameter::Integer));
    cursor.observe(&tables(lowest..lowest + 50)).unwrap();
    assert!(cursor.advance(QUICK, PLENTY));
    assert_eq!(parameters(&cursor), [200, lowest + 50].map(SqlParameter::Integer));
    assert!(cursor.observe(&tables(lowest..lowest + 1)).is_err(), "a table can't come twice");
    cursor.observe(&tables(highest - 199..highest + 1)).unwrap();
    assert!(!cursor.advance(QUICK, PLENTY), "there is no ID after the highest one");
    assert!(cursor.read_everything());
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
        cursor.observe(&tables((read as i64 + 1..).take(cursor.limit))).unwrap();
        read += cursor.limit;
        if !cursor.advance(took, left) {
            return (pages, read, cursor.read_everything());
        }
        pages += 1;
    }
}

#[test]
fn a_catalog_that_runs_out_of_time_or_statements_ends_in_order_and_says_that_it_is_not_whole() {
    let tables =
        |max_queries| CatalogCursor::new(CatalogRead::Tables, &CollectionBudget { max_queries, ..budget(10_000) });
    assert_eq!(read_all(tables(MAX_QUERIES), QUICK, PLENTY), (12, 10_001, true));
    assert_eq!(read_all(tables(MAX_QUERIES), QUICK, Duration::from_millis(1_900)), (1, 50, false));
    assert_eq!(read_all(tables(MAX_QUERIES), Duration::from_millis(400), PLENTY), (12, 600, false));
    assert_eq!(read_all(tables(17), QUICK, PLENTY), (3, 1_050, false));
    assert_eq!(read_all(tables(4), QUICK, PLENTY), (1, 50, false));
    // Smaller pages don't help this server: 50, 25, 12 and 10 tables, and then it stops before one runs out of time.
    assert_eq!(read_all(tables(MAX_QUERIES), Duration::from_millis(900), PLENTY), (4, 97, false));
}
