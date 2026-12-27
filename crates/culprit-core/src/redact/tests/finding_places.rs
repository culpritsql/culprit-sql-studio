//! Where a shared copy of a finding differs from the original, place by place.

use super::{facts::every_fact, redact_finding_in, snapshot_with_foreign_plans};
use crate::{Finding, test_support::plan_fixture};
use culprit_check_kit::test_support::unworded_finding;
use culprit_model::finding::{FindingMessages, QueryRef, Subject, SubjectKind};
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::{EngineId, Fix, Metric, StatementSqlSource, SuggestedSql, message};
use culprit_portable_roster::{BuiltinPlan, builtin_roster, engine_ids};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// The name of an index can be an expression, and that one can have a value in it.
const NAME: &str = "lower('private-note')";
const TEXT: &str = "Card 4111";
const GONE: &str = "(gone)";

fn a_read() -> Message {
    message!("support.handle.read", position = "initial", table = NAME)
}

/// Each place that can hold a value holds one. No other place needs to be hidden.
fn finding() -> Finding {
    let mut finding = Finding::from(unworded_finding());
    let sql = r#"UPDATE "orders" SET note = 'private-note' WHERE state = "paid" AND id = 4111"#.into();
    finding.title = a_read().render();
    finding.summary = TEXT.into();
    finding.subject = Subject { kind: SubjectKind::Index, name: NAME.into() };
    finding.impact.label = a_read().render();
    finding.metrics = vec![Metric::text(TEXT, TEXT), Metric::text("", NAME)];
    finding.queries = vec![QueryRef { id: "2041".into(), plan_node: None, note: Some(TEXT.into()) }];
    finding.fix = Some(Fix {
        summary: a_read().render(),
        sql: Some(SuggestedSql::Statement { text: sql, source: StatementSqlSource::User, follow_up: None }),
        cost: Some(TEXT.into()),
    });
    finding.verify = vec![a_read().render()];
    finding.caveats = vec![TEXT.into()];

    finding.facts = every_fact();
    let quoted = message!("check.query_family.caveat.sample", sample = "SELECT 'private-note'");
    finding.facts.case.as_mut().unwrap().headline = Some(quoted.into());
    let facts = &mut finding.facts.base;
    facts.messages = FindingMessages {
        title: Some(a_read()),
        fix_summary: Some(a_read()),
        verify: vec![a_read()],
        metric_texts: [(1, MessageValue::Text(NAME.into()))].into(),
        other: vec![a_read()],
        ..Default::default()
    };
    facts.table = Some(NAME.into());
    facts.index_keys = vec![NAME.into()];
    facts.histogram_columns = vec![NAME.into()];
    facts.deadlock_group.as_mut().unwrap().objects = vec!["app.items".into(), "'private-note'".into()];
    facts.cleanup_holder = Some("TCP://sync:pa55@replica.example".into());
    facts.cleanup_retention_key = Some("password=pa55".into());
    facts.rule_id = Some("SELECT 'private-note'".into());
    // Its engine would read the texts too. Here only the engine of the scan does.
    facts.original_row = None;
    finding
}

/// The same for all engines, except for the SQL of the fix.
fn hidden(sql: &str) -> Value {
    let read = "A read from lower('?')";
    json!({
        "/title": read,
        "/summary": "…",
        "/subject/name": "lower('?')",
        "/impact/label": read,
        "/metrics/0/label": "…",
        "/metrics/0/text": "…",
        "/metrics/1/text": "lower('?')",
        "/queries/0/note": "…",
        "/fix/summary": read,
        "/fix/sql/text": sql,
        "/fix/cost": "…",
        "/verify/0": read,
        "/caveats/0": "…",
        "/facts/messages/title/arguments/table/value": "lower('?')",
        "/facts/messages/fix_summary/arguments/table/value": "lower('?')",
        "/facts/messages/verify/0/arguments/table/value": "lower('?')",
        "/facts/messages/metric_texts/1/value": "lower('?')",
        "/facts/messages/other/0/arguments/table/value": "lower('?')",
        "/facts/case/headline/text": "One of them, as recorded:\nSELECT '?'",
        "/facts/case/headline/source/arguments/sample/value": "SELECT '?'",
        "/facts/table": "lower('?')",
        "/facts/index_keys/0": "lower('?')",
        "/facts/histogram_columns/0": "lower('?')",
        "/facts/deadlock_group/objects/1": GONE,
        "/facts/cleanup_holder": "TCP://sync:…@replica.example",
        "/facts/cleanup_retention_key": "password=…",
        "/facts/rule_id": GONE,
        "/facts/statement/sql": GONE,
        "/facts/statement/start": GONE,
        "/facts/statement/end": GONE,
        "/facts/statement/line": GONE,
    })
}

/// Each value of a document by its place. An empty list or object is a value, too.
fn places(value: &Value) -> BTreeMap<String, Value> {
    fn collect(at: &str, value: &Value, places: &mut BTreeMap<String, Value>) {
        let inside: Vec<_> = match value {
            Value::Object(fields) => fields.iter().map(|(name, value)| (name.clone(), value)).collect(),
            Value::Array(items) => items.iter().enumerate().map(|(index, value)| (index.to_string(), value)).collect(),
            _ => vec![],
        };
        if inside.is_empty() {
            places.insert(at.to_owned(), value.clone());
        }
        for (name, value) in inside {
            collect(&format!("{at}/{name}"), value, places);
        }
    }
    let mut found = BTreeMap::new();
    collect("", value, &mut found);
    found
}

/// What stands in each place where the shared copy isn't as the original.
fn changes(original: &Finding, shared: &Finding) -> Value {
    let [original, shared] = [original, shared].map(|finding| places(&serde_json::to_value(finding).unwrap()));
    let all: BTreeSet<_> = original.keys().chain(shared.keys()).collect();
    let changed = all.into_iter().filter(|at| original.get(*at) != shared.get(*at));
    let changed = changed.map(|at| (at.clone(), shared.get(at).cloned().unwrap_or_else(|| GONE.into())));
    Value::Object(changed.collect::<Map<_, _>>())
}

#[test]
fn a_shared_finding_differs_from_the_original_in_these_places_and_no_other() {
    let roster = builtin_roster();
    let mut snapshot = snapshot_with_foreign_plans();
    // A word in double quotes can only be a name after UPDATE. After an equals sign some engines can take it for a text.
    let as_a_name = r#"UPDATE "orders" SET note = '?' WHERE state = "paid" AND id = ?"#;
    let as_a_text = r#"UPDATE "orders" SET note = '?' WHERE state = "?" AND id = ?"#;
    let engines: [(EngineId, &str); 6] = [
        (engine_ids::POSTGRES, as_a_name),
        (engine_ids::YUGABYTE, as_a_name),
        (engine_ids::CLICKHOUSE, as_a_name),
        (engine_ids::SQLITE, as_a_text),
        (engine_ids::MYSQL, as_a_text),
        (engine_ids::MSSQL, as_a_text),
    ];
    assert_eq!(engines.len(), roster.engines().len());
    let finding = finding();
    for (id, sql) in engines {
        snapshot.server.engine = id.clone();
        snapshot.identity.as_mut().unwrap().engine = id.clone();
        // The query has both plans that the finding names, so only its own engine reads the texts.
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        let plan = BuiltinPlan::new(plan_fixture(id.clone())).unwrap();
        (query.id, query.plan_id, query.plan) = ("2041".into(), Some("11".into()), Some(plan.clone()));
        let history = query.plan_history.as_mut().unwrap();
        (history.captured_plan_id, history.captured_plan) = (Some("12".into()), Some(plan));
        let engine = roster.require(&id).unwrap();
        let checked = crate::ResolvedSnapshot::open(&snapshot, &roster, engine).unwrap();
        let shared = redact_finding_in(&finding, &checked).unwrap();
        assert_eq!(changes(&finding, &shared), hidden(sql), "{id}");
        assert_eq!(changes(&shared, &redact_finding_in(&shared, &checked).unwrap()), json!({}), "{id}, shared again");
    }
}
