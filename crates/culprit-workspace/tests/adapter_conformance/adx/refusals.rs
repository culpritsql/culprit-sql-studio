//! Data Explorer quotes what it can't take, and the log, `/ready` and `outbox status` print the error that comes of it.
//! `dev/smoke-refusals.py` shows for the other stores what the finished program says. That program accepts only the
//! cloud addresses of Data Explorer, so its errors are compared here.
use super::queued::server;
use culprit_store_adx::{
    client::{QueryRequest, emulator_query},
    response::Column,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const CARD: &str = "4111 1111 1111 1111";
const OTHER_CARD: &str = "5500 0000 0000 0004";

/// Everything that Data Explorer can answer instead of rows, each with the row that it quotes.
fn answers(card: &str) -> Vec<(u16, String)> {
    let row = format!("UPDATE payments SET card = '{card}'");
    let refusal = json!({"error": {"code": "BadRequest", "message": row, "@message": row}});
    let mut answers = [400, 401, 403, 409, 429, 500, 503].map(|status| (status, refusal.to_string())).to_vec();
    let table = |id: Value, column: &str| {
        json!({"FrameType": "DataTable", "TableId": id, "TableKind": "PrimaryResult",
               "Columns": [{"ColumnName": column, "ColumnType": "long"}], "Rows": [[row]]})
    };
    let failed =
        json!({"FrameType": "DataSetCompletion", "HasErrors": true, "Cancelled": false, "OneApiErrors": [refusal]});
    let settled = json!({"FrameType": "DataSetCompletion", "HasErrors": false, "Cancelled": false});
    let header = json!({"FrameType": "DataSetHeader", "Version": "v2.0", "IsProgressive": false});
    answers.extend([
        (200, row.clone()),
        (200, refusal.to_string()),
        (200, json!([header, table(json!(0), "N"), failed]).to_string()),
        (200, json!([header, table(json!(0), &row), settled]).to_string()),
        (200, json!([header, table(json!(row), "N"), settled]).to_string()),
        (200, json!([header, {"FrameType": row}, settled]).to_string()),
    ]);
    answers
}

fn error((status, body): (u16, String)) -> String {
    let server = server(vec![(status, body)]);
    let port = server.origin.rsplit(':').next().unwrap().parse().unwrap();
    let request = QueryRequest {
        text: "CulpritOperationalV1 | summarize N=count()".into(),
        parameters: BTreeMap::new(),
        columns: vec![Column { column_name: "N".into(), column_type: "long".into() }],
        row_limit: 1,
        byte_limit: 64 * 1024,
    };
    let error = emulator_query(port, request).err().expect("an answer without rows is an error");
    server.join.join().unwrap();
    format!("{error:?}")
}

#[test]
fn an_error_is_the_same_whatever_row_the_answer_quotes() {
    for (quoted, other) in answers(CARD).into_iter().zip(answers(OTHER_CARD)) {
        let (case, said, same) = (format!("{quoted:?}"), error(quoted), error(other));
        assert!(!said.contains(CARD), "{case}: {said}");
        assert_eq!(said, same, "{case}");
    }
}
