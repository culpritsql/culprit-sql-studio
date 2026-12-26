use crate::catalog::MssqlCatalogAvailability;
use crate::catalog::reads::tables;
use crate::catalog::reads::tables::fixture::{metadata, row};
use crate::catalog::reads::tables::index_operations::decode;
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::UnfinishedIndexOperation;

const PAUSED: &str = r#"{"index":"by_day","state":1,"percent_done":40,"started_at":"2026-10-11T09:30:00"}"#;

fn with(operation: &str) -> NativeRow {
    replace(&row(), &[("unfinished_index_operation", Val::Text(operation.into()))])
}

#[tokio::test]
async fn a_table_says_which_index_operation_on_it_hasnt_ended() {
    let mut reader = FakeRead::new(vec![Ok(vec![metadata(true)]), Ok(vec![with(PAUSED), row()])]);
    let scan = tables::application(&mut reader, true).await.unwrap();
    let paused = UnfinishedIndexOperation {
        index: "by_day".into(),
        paused: true,
        started_at: "2026-10-11T09:30:00Z".into(),
        percent_done: 40,
    };
    let found: Vec<_> = scan.tables.iter().map(|table| table.row.unfinished_index_operation.clone()).collect();
    assert_eq!(found, [Some(paused), None]);
    let running = decode(&with(&PAUSED.replace(r#""state":1"#, r#""state":0"#))).unwrap();
    assert_eq!(running.unfinished.map(|operation| operation.paused), Some(false));
}

/// Its statement can hold values of the table, an older server doesn't have the view, and asking it for every table
/// takes seconds. So the read first lists the tables that have an operation, and asks for those only.
#[tokio::test]
async fn the_read_asks_for_no_statement_and_names_the_view_only_where_it_lists_something() {
    let mut reader = FakeRead::new(vec![Ok(vec![metadata(true)]), Ok(vec![row()])]);
    tables::application(&mut reader, true).await.unwrap();
    let sql = &reader.calls[1].sql;
    assert!(!sql.contains("sql_text"));
    let asked: Vec<&str> = sql.split("FROM sys.index_resumable_operations r").collect();
    assert_eq!(asked.len(), 3, "once for the tables that have one, and once for each of those");
    assert!(asked[0].contains("IF @culprit_index_operations=0\n EXEC"), "{}", asked[0]);
    let of_a_table = "CASE WHEN t.object_id IN('+@culprit_index_operation_tables+N') THEN (SELECT TOP(1) r.name";
    assert!(asked[1].contains(of_a_table), "{}", asked[1]);
}

#[test]
fn a_view_that_cant_be_read_isnt_a_table_without_an_operation() {
    let unread = |status| decode(&replace(&row(), &[("unfinished_index_operation_availability", Val::Int(status))]));
    let availability = |status| unread(status).unwrap().availability;
    assert_eq!(availability(0), MssqlCatalogAvailability::Available);
    assert!([1, 2, 3].map(availability).iter().all(|answer| *answer != MssqlCatalogAvailability::Available));
    let refused = replace(&with(PAUSED), &[("unfinished_index_operation_availability", Val::Int(2))]);
    assert!(decode(&refused).is_err(), "a view that nobody read lists nothing");
}

#[test]
fn an_operation_in_another_form_is_refused() {
    for (part, other) in [
        (r#""state":1"#, r#""state":2"#),
        (r#""percent_done":40"#, r#""percent_done":101"#),
        ("by_day", ""),
        ("2026-10-11T09:30:00", "yesterday"),
        (r#""state":1"#, r#""state":1,"sql_text":"CREATE""#),
    ] {
        assert!(decode(&with(&PAUSED.replace(part, other))).is_err(), "{other}");
    }
}
