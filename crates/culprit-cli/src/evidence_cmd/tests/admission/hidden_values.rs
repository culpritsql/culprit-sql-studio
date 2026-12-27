//! With anything that is made from a value that a reader doesn't see, somebody could try values until one fits.
use super::*;
use crate::test_support::hidden_value::{TWO_VALUES, assert_look_the_same};
use culprit_core::telemetry::{CollectionDescription, ObjectDefinitionRecord, TelemetryRecord};
use culprit_workspace::fixture_admission::recorded;
use serde_json::Value;
use std::collections::BTreeSet;

/// The digests that the rows have of their texts before the values were masked.
fn digests_of_texts(record: &Value, found: &mut BTreeSet<String>) {
    match record {
        Value::Object(fields) => {
            found.extend(fields.get("native_sha256").and_then(Value::as_str).map(str::to_owned));
            fields.values().for_each(|value| digests_of_texts(value, found));
        }
        Value::Array(rows) => rows.iter().for_each(|row| digests_of_texts(row, found)),
        _ => {}
    }
}

/// SQL Server's handles hold a hash of the text with its values. The one of a procedure begins with 03 and doesn't.
fn hash_handles_again(record: &mut Value, value: &str) {
    match record {
        Value::Object(fields) => {
            for name in ["sql_handle", "plan_handle"] {
                let Some(Value::String(handle)) = fields.get_mut(name) else { continue };
                if !handle.starts_with("0x03") {
                    *handle = format!("0x02{}", digest(format!("{handle} with {value}").as_bytes()));
                }
            }
            fields.values_mut().for_each(|field| hash_handles_again(field, value));
        }
        Value::Array(rows) => rows.iter_mut().for_each(|row| hash_handles_again(row, value)),
        _ => {}
    }
}

/// The same rows, had each of these texts held `value`. A proof beside a text repeats its digest, so that changes, too.
fn rows_with(value: &str, records: &[TelemetryRecord]) -> Vec<TelemetryRecord> {
    let mut texts = BTreeSet::new();
    let mut rows = serde_json::to_value(records).unwrap();
    hash_handles_again(&mut rows, value);
    digests_of_texts(&rows, &mut texts);
    let mut rows = rows.to_string();
    for text in texts {
        rows = rows.replace(&text, &digest(format!("{text} with {value}").as_bytes()));
    }
    let rows: Vec<TelemetryRecord> = serde_json::from_str(&rows).unwrap();
    rows.into_iter()
        .map(|row| match row {
            TelemetryRecord::ObjectDefinition(row) => {
                TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(row.source, row.fact).unwrap())
            }
            row => row,
        })
        .collect()
}

/// Every answer of the archive commands about one capture.
async fn answers(source: CollectionDescription, rows: Vec<TelemetryRecord>) -> Vec<(String, String)> {
    let fixture = ReadOnlyFixture::capture(source, rows).await;
    let service = service(&fixture, culprit_portable_roster::builtin_roster());
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    let mut answers = Vec::new();
    for format in [Format::Json, Format::Text] {
        let mut read = Vec::new();
        let request = EvidenceRequest {
            range_id: fixture.manifest.range_id.clone(),
            families: vec![EvidenceFamily::ObjectDefinitions],
            budget: EvidenceReadBudget::default(),
        };
        let plan = ReadPlan {
            families: request.families.clone(),
            analysis: None,
            population: None,
            companions: Default::default(),
        };
        let captures = read_captures(&service, &request, &plan.companions, &CancellationToken::new()).await.unwrap();
        let mut output = EvidenceOutput { format, limit: bounded_output::DEFAULT_JSON_BYTES, writer: &mut read };
        assert_eq!(present_captures(&service, &plan, captures, &mut output).unwrap(), 0);
        answers.push((format!("read as {format:?}"), text(read)));

        let mut plans = Vec::new();
        analyze(&fixture, &service, "cached-plans", format, &mut plans).await.unwrap();
        answers.push((format!("cached-plans as {format:?}"), text(plans)));

        let mut overhead = Vec::new();
        let token = CancellationToken::new();
        let mut session = service.session(EvidenceReadBudget::default(), &token).unwrap();
        let metadata = session.read_metadata(&fixture.manifest.range_id).await.unwrap();
        let mut output = EvidenceOutput { format, limit: bounded_output::DEFAULT_JSON_BYTES, writer: &mut overhead };
        present_source_overhead(&metadata, service.roster(), &mut output).unwrap();
        answers.push((format!("source-overhead as {format:?}"), text(overhead)));
    }
    answers
}

#[tokio::test]
async fn two_captures_that_differ_only_in_a_hidden_value_look_the_same_to_whoever_may_not_see_it() {
    let mut kinds = BTreeSet::new();
    for (number, (source, records)) in recorded::object_definition_evidence_cases().into_iter().enumerate() {
        let [first, other] = TWO_VALUES.map(|value| rows_with(value, &records));
        if first == other {
            continue;
        }
        for row in &first {
            let TelemetryRecord::ObjectDefinition(row) = row else { continue };
            kinds.insert(match &row.fact {
                ObjectDefinitionFact::RetainedPlan(_) => "a cached plan",
                ObjectDefinitionFact::Statement(_) => "a statement",
                _ => "an object",
            });
        }
        let [first, other] = [answers(source.clone(), first).await, answers(source, other).await];
        for ((door, first), (_, other)) in first.iter().zip(&other) {
            assert_look_the_same(&format!("case {number}: {door}"), [first, other]);
        }
    }
    assert_eq!(kinds.into_iter().collect::<Vec<_>>(), ["a cached plan", "a statement", "an object"]);
}
