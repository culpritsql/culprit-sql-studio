//! What the archive tells everybody about a question. The proof, the server's name and the answer stay in the private
//! original.
use super::every_question::incidents_that_ask;
use culprit_core::telemetry::{
    DiagnosticRevision, SourceReadQuestion,
    publication::{PublishedRevision, published},
};
use culprit_model::{ErrorCode, valid_digest};
use serde_json::Value;
use std::collections::BTreeSet;

/// The private parts of a question, of an investigation and of an incident.
const QUESTION: [&str; 6] =
    ["/focus/target", "/focus/prerequisite", "/asked_as", "/state/issue", "/state/answer", "/last_try"];
const INVESTIGATION: [&str; 4] = [
    "/intent/focus",
    "/intent/qualification/scope",
    "/intent/qualification/receipt/scope",
    "/intent/qualification/receipt/read_metrics",
];
const INCIDENT: [&str; 1] = ["/episode/scope"];

/// The words that the archive has for a question and for what it withholds.
const OWN_WORDS: [&str; 20] = [
    "answer",
    "answered",
    "builtin-safety",
    "collecting",
    "database",
    "deferred",
    "focus",
    "measured",
    "native-read",
    "pending",
    "proof",
    "reason",
    "recovered",
    "scope",
    "shared",
    "shared-question",
    "stopped",
    "target",
    "trial",
    "withheld",
];

fn texts(value: &Value) -> BTreeSet<&str> {
    match value {
        Value::String(text) => BTreeSet::from([text.as_str()]),
        Value::Array(values) => values.iter().flat_map(texts).collect(),
        Value::Object(fields) => fields.values().flat_map(texts).collect(),
        Value::Null | Value::Bool(_) | Value::Number(_) => BTreeSet::new(),
    }
}

fn take(from: &mut Value, places: &[&str]) -> Vec<Value> {
    places.iter().filter_map(|place| from.pointer_mut(place).map(Value::take)).collect()
}

/// Each text of the public copy is one that the original has outside its private parts, or a word or digest of Culprit.
fn assert_the_copy_withholds_what_is_private(revision: &DiagnosticRevision, question: SourceReadQuestion) {
    let copy = published(revision).unwrap();
    let mut row = serde_json::to_value(&copy).unwrap();
    let read: PublishedRevision = serde_json::from_value(row.clone()).unwrap();
    assert_eq!(read, copy, "{question:?} is read back by the type that wrote it");
    let links = [read.referenced_evidence().unwrap().len(), revision.referenced_evidence().unwrap().len()];
    assert_eq!(links[0], links[1], "{question:?} names every row that its original names");
    // The archive writes the key of the scope instead.
    take(&mut row, &INCIDENT);

    let mut original = serde_json::to_value(revision).unwrap();
    let mut private = take(&mut original, &INCIDENT);
    let asked = original["episode"]["source_reads"].as_array_mut().unwrap().iter_mut();
    private.extend(asked.flat_map(|asked| take(asked, &QUESTION)));
    private.extend(original.get_mut("investigation").into_iter().flat_map(|event| take(event, &INVESTIGATION)));
    let private = Value::Array(private);

    let open: BTreeSet<_> = texts(&original).into_iter().chain(OWN_WORDS).collect();
    let shown: Vec<_> = texts(&row).difference(&open).copied().filter(|text| !valid_digest(text)).collect();
    assert!(shown.is_empty(), "{question:?} shows {shown:?}");
    assert!(texts(&private).difference(&open).any(|text| !valid_digest(text)), "{question:?} has nothing to withhold");
}

/// A question that no login may ask has its proof, its server and a reason, whatever kind it is.
#[tokio::test]
async fn the_archive_shows_nothing_private_of_any_question_and_reads_its_own_copy() {
    for question in SourceReadQuestion::all() {
        for incident in incidents_that_ask(question) {
            let mut runtime = incident.await;
            runtime.fixture.backend.source_read_result = None;
            runtime.fixture.backend.focus_refusal = Some(ErrorCode::PermissionDenied);
            assert!(runtime.enroll().await, "nobody asks {question:?}");
            let job = runtime.take_focus().await;
            let result = runtime.execute(&job).await;
            runtime.finish(result.outcome).await;
            runtime.reconcile().await;
            let mut told = false;
            for (incident, _) in runtime.issues().await {
                for revision in runtime.stored_revisions(&incident).await {
                    told |= revision.investigation.is_some() && revision.episode.source_reads.get(question).is_some();
                    assert_the_copy_withholds_what_is_private(&revision, question);
                }
            }
            assert!(told, "the archive has no attempt to ask {question:?}");
        }
    }
}
