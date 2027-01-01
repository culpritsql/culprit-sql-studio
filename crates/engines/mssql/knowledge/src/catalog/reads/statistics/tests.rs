use super::fixture::row;
use super::*;
use crate::catalog::statistics::MssqlStatisticsSnapshot;
use crate::row::{NativeRow, Val, lacks, replace};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use culprit_model::Counter;
use culprit_protocol::CollectionStop;

fn unavailable() -> NativeRow {
    replace(
        &row(),
        &[
            ("properties_available", Val::Int(0)),
            ("last_updated_without_offset", Val::Null),
            ("display_updated_at", Val::Null),
            ("rows", Val::Null),
            ("rows_sampled", Val::Null),
            ("steps", Val::Null),
            ("unfiltered_rows", Val::Null),
            ("modification_counter", Val::Null),
        ],
    )
}
#[tokio::test]
async fn shared_rows_preserve_exact_counts_native_time_and_missing_properties() {
    let value = MssqlStatisticsSnapshot::decode(&row()).unwrap();
    assert_eq!(value.rows, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(value.modifications, Some(Counter::new(0)));
    assert_eq!(value.last_updated_without_offset.as_deref(), Some("2026-11-10T07:00:10.123"));
    assert_eq!(value.modifications_reset, culprit_model::ResetMarker::Unknown);
    let mut reader = FakeRead::new(vec![Ok(vec![row(), unavailable()])]);
    let app = application(&mut reader).await.unwrap();
    assert!(!app.properties_complete);
    assert_eq!(app.statistics.len(), 2, "a missing properties row cannot erase its catalog entry");
    assert!(app.statistics[1].rows.is_none());
    assert!(app.statistics[1].modifications.is_none());
    assert_eq!(app.statistics[0].last_updated.as_deref(), Some("2026-11-10T05:00:10Z"));
}
/// A look at the names before the properties and another one after them would double the work.
#[test]
fn the_names_and_the_properties_come_from_one_look() {
    let sql = select_sql();
    for view in ["sys.stats ", "sys.tables ", "sys.dm_db_stats_properties("] {
        assert_eq!(sql.matches(view).count(), 1, "{view}");
    }
    assert!(sql.contains("st.is_temporary=0") && !sql.contains("#culprit"));
}
/// With them in the statement about the rows, the server read the names again for each of them.
#[test]
fn the_names_of_the_tables_are_read_once_and_not_for_each_row() {
    let indexes = crate::catalog::reads::indexes::Layout::of_releases(
        crate::catalog::reads::indexes::IndexState::Use,
        culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES,
    );
    let indexes = indexes.iter().map(crate::catalog::reads::indexes::select_sql);
    for sql in indexes.chain([select_sql()]) {
        let (named, rows) = sql.rsplit_once("SELECT TOP (@P1)").unwrap();
        for names in ["sys.schemas ", "sys.tables ", "sys.objects "] {
            assert!(named.contains(names) && !rows.contains(names), "{names}: {rows}");
        }
    }
}
#[test]
fn absent_or_invalid_properties_do_not_become_zero_or_an_epoch() {
    let empty = MssqlStatisticsSnapshot::decode(&unavailable()).unwrap();
    assert!(!empty.properties_available && empty.rows.is_none());
    let empty_blob = replace(&unavailable(), &[("properties_available", Val::Int(1))]);
    assert!(MssqlStatisticsSnapshot::decode(&empty_blob).unwrap().last_updated_without_offset.is_none());
    for change in [
        ("modification_counter", Val::Int(-1)),
        ("auto_created", Val::Null),
        ("properties_available", Val::Int(0)),
        ("stats_id", Val::Int(0)),
        ("last_updated_without_offset", Val::Text("2026-11-10T07:00:10Z".into())),
    ] {
        assert!(MssqlStatisticsSnapshot::decode(&replace(&row(), &[change])).is_err());
    }
}
#[tokio::test]
async fn a_count_that_can_not_be_right_is_missing_from_its_own_statistics() {
    let sent = replace(&row(), &[("modification_counter", Val::Int(-1)), ("steps", Val::Int(i64::MAX))]);
    let read = application(&mut FakeRead::new(vec![Ok(vec![sent, row()])])).await.unwrap();
    let shown = read.statistics.iter().map(|one| (one.rows.is_some(), one.modifications.is_some()));
    assert_eq!(shown.collect::<Vec<_>>(), [(true, false), (true, true)]);
    assert_eq!(read.unread_counts, [lacks("steps", 1), lacks("modification_counter", 1)]);
    assert!(read.properties_complete);
}
#[tokio::test]
async fn oversized_and_failed_native_reads_never_fall_back_or_claim_complete_properties() {
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    assert!(application(&mut reader).await.is_err());
    assert_eq!(reader.calls.len(), 1);
    let mut reader = FakeRead::new(vec![Ok(vec![row(); APPLICATION_STATISTICS + 1])]);
    assert!(application(&mut reader).await.is_err());
    assert_eq!(reader.calls.len(), 1);
}
