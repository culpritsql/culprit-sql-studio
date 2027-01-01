//! The scripted servers of the incident tests answer as the documentation says. Here a real server says which columns each
//! of the statements has, of which types, and which name each error has.
use super::*;
use crate::troubles::{FAILURES, asked::all_answers};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct Answer {
    meta: Vec<Column>,
}

#[derive(Deserialize)]
struct Column {
    name: String,
    #[serde(rename = "type")]
    kind: String,
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse fixture"]
async fn a_real_server_has_every_column_and_every_error_that_the_scripted_ones_answer_with() {
    let provider = login_to(Some("orders"), Limited, server());
    let answers = all_answers().await;
    // Who it is and what it shows, both logs, the statements and the one run.
    assert!(answers.len() >= 8, "only {} statements have a row", answers.len());
    let plans = "SELECT count() > 0 FROM system.columns \
                 WHERE database='system' AND table='query_log' AND name='query_plan' AND type='JSON'";
    let records_plans = provider.run(plans, 1).await.unwrap().rows == [[1]];
    let mut wrong = vec![];
    for (sql, (values, rows)) in answers {
        // The driver asks a server for the plans of its queries only if it records them. The scripted one does.
        if !records_plans && sql.contains("query_plan") && !sql.contains("AS present") {
            println!("this server records no plans, so nothing is compared with it: {sql}");
            continue;
        }
        let values = values.into_iter().map(|(name, value)| (&*name.leak(), value)).collect();
        let client = provider.client.with_budget(&CollectionBudget::default(), None).unwrap();
        let problems = match client.dispatch(sql.clone(), values, QueryOutput::Native).await {
            Ok(answer) => differences(&rows, &serde_json::from_slice::<Answer>(&answer).unwrap().meta),
            Err(refused) => vec![format!("the server refuses it: {refused}")],
        };
        wrong.extend(problems.into_iter().map(|problem| format!("{problem}\n    {sql}")));
    }
    for (kind, code, name, ..) in FAILURES {
        let real = provider.run(&format!("SELECT errorCodeToName({code})"), 1).await.unwrap().rows;
        if real != [[*name]] {
            wrong.push(format!("{kind}: error {code} is {real:?}, not {name}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

fn differences(rows: &[Value], real: &[Column]) -> Vec<String> {
    let real: BTreeMap<_, _> = real.iter().map(|column| (column.name.as_str(), column.kind.as_str())).collect();
    let mut wrong = vec![];
    for row in rows.iter().map(|row| row.as_object().unwrap()) {
        wrong.extend(real.keys().filter(|name| !row.contains_key(**name)).map(|name| format!("no answer has {name}")));
        for (name, value) in row {
            match real.get(name.as_str()) {
                None => wrong.push(format!("no column {name}")),
                Some(kind) if !is_sent_as(kind, value) => {
                    wrong.push(format!("{name} is {kind}, and {value} isn't one"));
                }
                Some(_) => {}
            }
        }
    }
    wrong.sort();
    wrong.dedup();
    wrong
}

/// Whether ClickHouse writes a value of this type like that.
/// <https://clickhouse.com/docs/interfaces/formats/JSON>
fn is_sent_as(kind: &str, value: &Value) -> bool {
    let (outer, inner) = match kind.split_once('(') {
        Some((outer, inner)) => (outer, inner.strip_suffix(')').unwrap()),
        None => (kind, ""),
    };
    match (outer, value) {
        ("Nullable", _) => value.is_null() || is_sent_as(inner, value),
        ("LowCardinality", _) => is_sent_as(inner, value),
        ("Array", Value::Array(values)) => values.iter().all(|value| is_sent_as(inner, value)),
        ("Map", Value::Object(values)) => values.values().all(|value| is_sent_as(parts(inner)[1], value)),
        ("Tuple", Value::Array(values)) => {
            let kinds = parts(inner);
            kinds.len() == values.len() && kinds.iter().zip(values).all(|(kind, value)| is_sent_as(kind, value))
        }
        ("Tuple", Value::Object(values)) => {
            let fields: Vec<_> = parts(inner).into_iter().filter_map(|field| field.split_once(' ')).collect();
            let has = |(name, kind): &(&str, &str)| values.get(*name).is_some_and(|value| is_sent_as(kind, value));
            fields.len() == values.len() && fields.iter().all(has)
        }
        ("Array" | "Map" | "Tuple", _) => false,
        ("Float32" | "Float64", _) => value.is_number(),
        ("Bool", _) => value.is_boolean(),
        (whole, _) if whole.starts_with("UInt") => value.is_u64(),
        (whole, _) if whole.starts_with("Int") => value.is_i64(),
        _ => value.is_string(),
    }
}

/// `UInt8, Array(Tuple(String, UInt8))` has two.
fn parts(kinds: &str) -> Vec<&str> {
    let mut depth = 0;
    let between = |one: char| {
        depth += match one {
            '(' => 1,
            ')' => -1,
            _ => 0,
        };
        one == ',' && depth == 0
    };
    kinds.split(between).map(str::trim).collect()
}

#[test]
fn a_value_has_to_be_of_the_type_that_the_server_names() {
    use serde_json::json;
    for (kind, value, is_one) in [
        ("LowCardinality(Nullable(String))", json!(null), true),
        ("UInt64", json!(-1), false),
        ("Map(LowCardinality(String), UInt64)", json!({ "SelectedParts": 6 }), true),
        ("Map(LowCardinality(String), UInt64)", json!({ "SelectedParts": "6" }), false),
        ("Tuple(failures UInt64, runs UInt64)", json!({ "failures": 1, "runs": 2 }), true),
        ("Tuple(failures UInt64, runs UInt64)", json!({ "failures": 1 }), false),
        ("Array(Tuple(String, Map(String, UInt64), Array(String)))", json!([["a", { "b": 1 }, ["c"]]]), true),
        ("Array(Tuple(String, Map(String, UInt64), Array(String)))", json!([["a", { "b": 1 }]]), false),
        ("Enum8('QueryStart' = 1, 'QueryFinish' = 2)", json!("QueryFinish"), true),
        ("DateTime64(6)", json!(1), false),
    ] {
        assert_eq!(is_sent_as(kind, &value), is_one, "{kind}: {value}");
    }
}
