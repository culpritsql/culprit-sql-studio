//! The fields of the CLI's JSON, for one demo of each engine: what a script or an agent would lose if a field were
//! renamed, dropped or filled differently. The whole JSON is up to 390 KB per engine, so `tests/said/json/<engine>.txt`
//! holds one line per field instead: its path, its first value, how many values it has, how many are null, and a
//! fingerprint of all of them. A renamed field shows as one line out and one in, with the same fingerprint when its
//! values came through unchanged; a line whose fingerprint alone changed has a different value further down the list.

use super::{execute, home, pin};
use serde_json::Value;
use std::collections::BTreeMap;

/// Each engine's demo, and a finding of it that names a query and (where the demo has one) a statement to run.
const DEMOS: [(&str, &str, &str); 6] = [
    ("mssql", "fixtures/mssql-demo.report.json", "missing-index:shop.order_items(order_id)"),
    ("postgres", "fixtures/pg-demo.report.json", "filtered-scan:public.orders(customer_id)"),
    ("mysql", "fixtures/mysql-demo.report.json", "failing-query:4515abd524a46f37"),
    ("sqlite", "fixtures/sqlite-demo.report.json", "unindexed-fk:main.orders(customer_id)"),
    ("yugabyte", "fixtures/yugabyte-demo.report.json", "unindexed-fk:public.orders(customer_id)"),
    ("clickhouse", "fixtures/clickhouse-demo.json", "heavy-query:18147323739976296011"),
];

/// Characters of a value shown; the fingerprint covers the rest.
const SHOWN: usize = 100;

#[test]
fn json_has_the_fields_it_had() {
    // `scan` needs a database; it prints what `findings` prints, plus the saved report's path.
    let changed: Vec<String> = DEMOS
        .iter()
        .filter_map(|(engine, file, finding)| {
            let h = home(&format!("json-{engine}"));
            let commands: [&[&str]; 6] = [
                &["findings", "x", "--report", file],
                &["show", "x", finding, "--report", file],
                &["top", "x", "--report", file],
                &["indexes", file],
                &["dashboard", file],
                &["waits", "--file", file],
            ];
            let said: Vec<String> = commands
                .iter()
                .map(|args| {
                    let args = [&["--format", "json"], *args].concat();
                    let output = execute(&h, &args, None);
                    assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
                    let body: Value = serde_json::from_slice(&output.stdout).expect("one JSON document");
                    format!("$ culprit {}\n{}", args.join(" "), fields(&body))
                })
                .collect();
            // Every engine is compared before the test fails, so one run shows the whole change.
            std::panic::catch_unwind(|| pin(&format!("json/{engine}"), &said.join("\n"))).err()?;
            Some(engine.to_string())
        })
        .collect();
    assert!(changed.is_empty(), "the JSON of {} changed: each difference is printed above", changed.join(", "));
}

/// One line per field, in path order. `[]` is every element of a list, and a list nested in itself (the steps of a
/// plan) keeps one path at any depth.
fn fields(body: &Value) -> String {
    let mut found = BTreeMap::new();
    collect(body, String::new(), &mut found);
    found.iter().map(|(path, values)| format!("{path} = {}\n", described(values))).collect()
}

fn collect(value: &Value, path: String, found: &mut BTreeMap<String, Vec<String>>) {
    match value {
        Value::Object(entries) if !entries.is_empty() => {
            for (key, value) in entries {
                // The build writes its own version, and its commit in CI.
                let build = path.ends_with("analyzer") && ["version", "revision"].contains(&key.as_str());
                let path = if path.is_empty() { key.clone() } else { format!("{path}.{key}") };
                if build {
                    found.entry(path).or_default().push("<build>".into());
                } else {
                    collect(value, path, found);
                }
            }
        }
        Value::Array(items) if !items.is_empty() => {
            let mut path = format!("{path}[]");
            if let Some((list, step)) = path.rsplit_once('.')
                && list.rsplit('.').next() == Some(step)
            {
                path = list.to_string();
            }
            for item in items {
                collect(item, path.clone(), found);
            }
        }
        // The last digits of a computed number can differ between platforms.
        Value::Number(number) if number.is_f64() => {
            let rounded: f64 = format!("{:.9e}", number.as_f64().unwrap()).parse().unwrap();
            found.entry(path).or_default().push(Value::from(rounded).to_string());
        }
        _ => found.entry(path).or_default().push(value.to_string()),
    }
}

fn described(values: &[String]) -> String {
    let first = values.iter().find(|value| *value != "null").unwrap_or(&values[0]);
    let cut = first.char_indices().nth(SHOWN).map(|(end, _)| end);
    let shown = cut.map_or(first.clone(), |end| format!("{}…", &first[..end]));
    let nulls = values.iter().filter(|value| *value == "null").count();
    let same = values.iter().all(|value| value == first);
    let mut notes = Vec::new();
    if values.len() > 1 {
        notes.push(if same { format!("all {}", values.len()) } else { format!("first of {}", values.len()) });
    }
    if !same && nulls > 0 {
        notes.push(format!("{nulls} null"));
    }
    if !same || cut.is_some() {
        let digest = ring::digest::digest(&ring::digest::SHA256, values.join("\n").as_bytes());
        notes.push(digest.as_ref()[..4].iter().fold("#".to_string(), |hex, byte| format!("{hex}{byte:02x}")));
    }
    if notes.is_empty() { shown } else { format!("{shown}  ({})", notes.join(", ")) }
}

#[test]
fn a_field_reads_as_one_line() {
    let body = serde_json::json!({
        "analyzer": {"version": "1.2.3", "revision": null},
        "queries": [{"id": "1", "ms": 0.1 + 0.2, "plan": null}, {"id": "2", "ms": 4.0, "plan": {}}],
        "root": {"steps": [{"op": "Sort", "steps": [{"op": "Scan", "steps": []}]}]},
        "tags": [true, true],
    });
    let said = fields(&body);
    let without_fingerprints: Vec<&str> = said.lines().map(|line| line.split(", #").next().unwrap()).collect();
    assert_eq!(
        without_fingerprints,
        [
            "analyzer.revision = <build>",
            "analyzer.version = <build>",
            "queries[].id = \"1\"  (first of 2",
            "queries[].ms = 0.3  (first of 2",
            "queries[].plan = {}  (first of 2, 1 null",
            "root.steps[].op = \"Sort\"  (first of 2",
            "root.steps[].steps = []",
            "tags[] = true  (all 2)",
        ]
    );
    // The first value is the same, and the second one isn't.
    let mut other = body.clone();
    other["queries"][1]["ms"] = 5.0.into();
    assert_ne!(fields(&other), said);
}
