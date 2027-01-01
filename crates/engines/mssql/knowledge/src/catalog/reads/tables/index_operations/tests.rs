use crate::catalog::MssqlCatalogAvailability;
use crate::catalog::reads::tables;
use crate::catalog::reads::tables::fixture::{columns, layout, row};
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
    let mut reader = FakeRead::new(vec![Ok(columns()), Ok(vec![with(PAUSED), row()])]);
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

/// Its statement can hold values of the table, and asking the view for every table takes seconds. So the read asks it once
/// for all of its tables, and never for the statement.
#[test]
fn the_view_is_asked_once_for_a_part_and_never_for_the_statement() {
    let sql = tables::select_sql(&layout(true));
    assert!(!sql.contains("sql_text"));
    let asked: Vec<&str> = sql.split("sys.index_resumable_operations").collect();
    assert_eq!(asked.len(), 2, "once");
    assert!(asked[0].contains("INSERT @operation"));
    assert!(asked[1].contains("FROM @operation r WHERE r.object_id=t.object_id"), "{}", asked[1]);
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
