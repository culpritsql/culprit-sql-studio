//! The scripted servers of the incident tests answer as the documentation says. Here a real server of the same release says
//! which columns each of the statements has, and of which types.
use super::OwnedServer;
use culprit_mysql_knowledge::reads::session::{Rec, Value};
use culprit_mysql_provider::{
    native_test_support::{Column, ColumnType, Conn, NativeError, Queryable},
    troubles,
};
use std::collections::BTreeMap;

/// A server in no group has no such variable. `group_replication::` reads both statements from a real group.
const ONLY_IN_A_GROUP: &str = "@@GLOBAL.group_replication_group_name";

#[tokio::test]
#[ignore = "requires an owned server"]
async fn a_real_server_has_every_column_that_the_scripted_one_answers_with() {
    let mut control = OwnedServer::open().control().await;
    let version: String = control.query_first("SELECT /* culprit */ VERSION()").await.unwrap().unwrap();
    let (unanswered, answers) = troubles::asks_of_release(Box::leak(version.into_boxed_str())).await;
    assert!(unanswered.is_empty(), "{unanswered:#?}");
    let compared = answers.values().filter(|rows| !rows.is_empty()).count();
    // The reads of one release need more than twenty statements, and most of them have an answer.
    assert!(compared > 10, "only {compared} answers have a row");
    let mut wrong = vec![];
    for (sql, rows) in answers.into_iter().filter(|(sql, _)| !sql.contains(ONLY_IN_A_GROUP)) {
        let problems = match columns(&mut control, &sql).await {
            Ok(real) => differences(&sql, &rows, &real),
            Err(refused) => vec![format!("the server refuses it: {refused}")],
        };
        wrong.extend(problems.into_iter().map(|problem| format!("{problem}\n    {sql}")));
    }
    control.disconnect().await.unwrap();
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// Nothing runs if the server can say it beforehand. A command such as `SHOW` says it only with its answer.
async fn columns(control: &mut Conn, sql: &str) -> Result<Vec<Column>, NativeError> {
    if is_a_command(sql) {
        let result = control.query_iter(sql).await?;
        let columns = result.columns().map(|columns| columns.to_vec()).unwrap_or_default();
        result.drop_result().await?;
        return Ok(columns);
    }
    let statement = control.prep(sql).await?;
    let columns = statement.columns().to_vec();
    control.close(statement).await?;
    Ok(columns)
}

fn is_a_command(sql: &str) -> bool {
    sql.trim_start().trim_start_matches("/* culprit */").trim_start().starts_with("SHOW")
}

/// The rows that a reader gets have their names in lower case. `SHOW GRANTS` puts the login into the name.
fn known_as(column: &str) -> String {
    let name = column.to_ascii_lowercase();
    match name.split_once(" for ") {
        Some(("grants", _)) => "grants".into(),
        _ => name,
    }
}

fn differences(sql: &str, rows: &[Rec], real: &[Column]) -> Vec<String> {
    let real: BTreeMap<_, _> = real.iter().map(|column| (known_as(&column.name_str()), column.column_type())).collect();
    let Some(first) = rows.first() else { return vec![] };
    let mut wrong = vec![];
    let scripted: Vec<_> = first.cells().map(|(name, _)| known_as(name)).collect();
    // A command has all its columns, and its reader takes some of them.
    if !is_a_command(sql) {
        let missing = real.keys().filter(|name| !scripted.contains(name));
        wrong.extend(missing.map(|name| format!("the server also has the column {name}")));
    }
    for (name, value) in rows.iter().flat_map(Rec::cells) {
        match real.get(&known_as(name)) {
            None => wrong.push(format!("no column {name}")),
            Some(kind) if !is_sent_as(*kind, value) => {
                wrong.push(format!("{name} is a {kind:?}, and {value:?} isn't one"))
            }
            Some(_) => {}
        }
    }
    wrong.sort();
    wrong.dedup();
    wrong
}

/// Whether the driver makes this value out of a column of this type.
fn is_sent_as(kind: ColumnType, value: &Value) -> bool {
    use ColumnType::*;
    let is_whole = matches!(
        kind,
        MYSQL_TYPE_TINY | MYSQL_TYPE_SHORT | MYSQL_TYPE_INT24 | MYSQL_TYPE_LONG | MYSQL_TYPE_LONGLONG | MYSQL_TYPE_YEAR
    );
    let is_floating = matches!(kind, MYSQL_TYPE_FLOAT | MYSQL_TYPE_DOUBLE);
    match value {
        Value::Null => true,
        Value::Int(_) | Value::UInt(_) => is_whole,
        Value::Float(_) | Value::Double(_) => is_floating,
        Value::Bytes(_) => !is_whole && !is_floating,
        Value::Date(..) | Value::Time(..) => false,
    }
}
