//! A scripted server answers as the documentation says. Here a real server is asked the same statements, and each column
//! and each field of the scripted rows has to exist there with the same type.
use culprit_pgwire::scripted_server::Reply;
use culprit_protocol::text_query::Row;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use tokio_postgres::{Client, SimpleQueryMessage, types::Type};

/// Recorded rows as the server sends them.
pub fn reply(rows: &[Row]) -> Reply {
    let Some(first) = rows.first() else { return Reply::Empty };
    let names_of = |row: &Row| row.fields().map(|(name, _)| name.to_owned()).collect::<Vec<_>>();
    let names = names_of(first);
    assert!(rows.iter().all(|row| names_of(row) == names), "the rows of one answer have the same columns: {names:?}");
    let values = rows.iter().map(|row| row.fields().map(|(_, value)| value.map(str::to_owned)).collect());
    Reply::Rows(names.into_iter().map(|name| &*name.leak()).collect(), values.collect())
}

/// A row as text, by column.
pub type Fields = BTreeMap<String, Option<String>>;
/// The types that the values of each field of a JSON column have, by the source that the row names. A field that is
/// always null has none.
type Shapes = BTreeMap<String, BTreeMap<String, BTreeSet<&'static str>>>;

/// The first value of the last row.
pub async fn one(client: &Client, sql: &str) -> Option<String> {
    let mut rows = rows_of(client, sql).await.unwrap();
    rows.pop()?.into_values().next().flatten()
}

/// A refusal as a text, because a test lists it beside the others.
pub async fn rows_of(client: &Client, sql: &str) -> Result<Vec<Fields>, String> {
    let messages = client.simple_query(sql).await.map_err(|error| format!("the server refuses it: {error:?}"))?;
    let rows = messages.iter().filter_map(|message| match message {
        SimpleQueryMessage::Row(row) => {
            let named = row.columns().iter().enumerate();
            Some(named.map(|(at, column)| (column.name().to_owned(), row.get(at).map(str::to_owned))).collect())
        }
        _ => None,
    });
    Ok(rows.collect())
}

/// What is wrong with the scripted rows of one statement.
async fn differences(client: &Client, sql: &str, names: &[&str], rows: &[Vec<Option<String>>]) -> Vec<String> {
    let statement = match client.prepare(sql).await {
        Ok(statement) => statement,
        Err(error) => return vec![format!("the server refuses it: {error:?}")],
    };
    let types: BTreeMap<_, _> = statement.columns().iter().map(|column| (column.name(), column.type_())).collect();
    let (scripted, real): (BTreeSet<_>, BTreeSet<_>) =
        (names.iter().copied().collect(), types.keys().copied().collect());
    let mut wrong: Vec<_> = scripted.difference(&real).map(|name| format!("no column {name}")).collect();
    wrong.extend(real.difference(&scripted).map(|name| format!("the server also has the column {name}")));
    let rows: Vec<Fields> =
        rows.iter().map(|row| names.iter().map(|name| (*name).to_owned()).zip(row.iter().cloned()).collect()).collect();
    for (name, value) in rows.iter().flatten().filter_map(|(name, value)| Some((name, value.as_ref()?))) {
        if let Some(real) = types.get(name.as_str()).filter(|real| !is_written_as(real, value)) {
            wrong.push(format!("{name} is a {real}, and {value:?} isn't one"));
        }
    }
    let scripted = shapes(&rows);
    if !scripted.is_empty() {
        assert!(statement.params().is_empty(), "nobody bound the list of: {sql}");
        match rows_of(client, sql).await {
            Ok(real) => wrong.extend(other_fields(&scripted, &shapes(&real))),
            Err(refused) => wrong.push(refused),
        }
    }
    wrong.sort();
    wrong.dedup();
    wrong
}

/// As the server writes a value of this type as text.
fn is_written_as(real: &Type, value: &str) -> bool {
    match *real {
        Type::BOOL => ["t", "f"].contains(&value),
        Type::INT2 | Type::INT4 | Type::INT8 => value.parse::<i64>().is_ok(),
        Type::OID => value.parse::<u32>().is_ok(),
        Type::FLOAT4 | Type::FLOAT8 | Type::NUMERIC => value.parse::<f64>().is_ok(),
        Type::JSON | Type::JSONB => serde_json::from_str::<Value>(value).is_ok(),
        Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME => true,
        // A type that no statement answered with yet.
        _ => false,
    }
}

fn shapes(rows: &[Fields]) -> Shapes {
    let mut all = Shapes::new();
    for row in rows {
        let source = row.get("native_source").cloned().flatten();
        for (column, value) in row {
            let Some(value) = value.as_deref().and_then(|value| serde_json::from_str(value).ok()) else { continue };
            if matches!(value, Value::Object(_) | Value::Array(_)) {
                let source = source.clone().unwrap_or_else(|| column.clone());
                note(&value, String::new(), all.entry(source).or_default());
            }
        }
    }
    all
}

fn note(value: &Value, path: String, all: &mut BTreeMap<String, BTreeSet<&'static str>>) {
    let kind = match value {
        Value::Object(fields) => {
            return fields.iter().for_each(|(name, value)| note(value, format!("{path}.{name}"), all));
        }
        Value::Array(values) => return values.iter().for_each(|value| note(value, format!("{path}[]"), all)),
        Value::Null => None,
        Value::Bool(_) => Some("boolean"),
        Value::Number(_) => Some("number"),
        Value::String(_) => Some("text"),
    };
    all.entry(path).or_default().extend(kind);
}

fn other_fields(scripted: &Shapes, real: &Shapes) -> Vec<String> {
    let mut wrong = vec![];
    for (source, scripted) in scripted {
        let Some(real) = real.get(source) else {
            wrong.push(format!("the server has no row of {source}, so nobody compared its fields"));
            continue;
        };
        for (field, kinds) in scripted {
            match real.get(field) {
                None => wrong.push(format!("{source} has no {field}")),
                Some(found) if !kinds.is_empty() && !found.is_empty() && kinds.is_disjoint(found) => {
                    wrong.push(format!("{source}{field} is {found:?} and not {kinds:?}"));
                }
                Some(_) => {}
            }
        }
        let more = real.keys().filter(|field| !scripted.contains_key(*field));
        wrong.extend(more.map(|field| format!("{source} also has {field}")));
    }
    wrong
}

/// What is wrong with the scripted rows of all statements.
pub async fn all_differences(client: &Client, statements: impl IntoIterator<Item = (String, Reply)>) -> Vec<String> {
    let mut wrong = vec![];
    for (sql, reply) in statements {
        let Reply::Rows(names, rows) = reply else { continue };
        let found = differences(client, &sql, &names, &rows).await;
        if !found.is_empty() {
            wrong.push(format!("{}\n\nof {sql}", found.join("\n")));
        }
    }
    wrong
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_rows_keep_their_columns_and_their_nulls() {
        let row = |id: &str, note: Option<&str>| {
            Row::from_fields(
                [("id", Some(id)), ("note", note)].map(|(name, value)| (name.into(), value.map(Into::into))),
            )
        };
        let text = |value: &str| Some(value.to_owned());
        let sent = reply(&[row("7", Some("kept")), row("8", None)]);
        assert_eq!(sent, Reply::Rows(vec!["id", "note"], vec![vec![text("7"), text("kept")], vec![text("8"), None]]));
        assert_eq!(reply(&[]), Reply::Empty);
    }
}
