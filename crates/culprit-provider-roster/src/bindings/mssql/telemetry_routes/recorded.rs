//! Plays each read of SQL Server's table against the servers that its declaration recorded, opened as the host opens it, and
//! checks what every read has to keep. So a new read needs no test here.
mod parts;

use super::{scheduled::capture, *};
use crate::mssql::MssqlFact;
use culprit_core::facts::EngineFact;
use culprit_model::{Error, StateSourceCoverage, coverage::MissingRight, error::SourceRefusal};
use culprit_mssql::{
    reads::{CUSTOMER_VALUE, PagedRead, PointRead, ReadVisitor, SelectedRead, Tried},
    session::stops_remaining_reads,
};
use culprit_mssql_provider::{
    capture_recipes::{CaptureRead, DECLARED, Reader},
    native_test_support::scripted::recorded::{Asked, Lacks, Needed, Recorded},
};
use culprit_protocol::{DefinitionFields, SamplePayload, activity::ACTIVITY_TEXTS};
use futures_util::FutureExt;
use parts::Seen;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    panic::AssertUnwindSafe,
};

/// What one server answered, and what it was asked.
struct Played {
    answer: culprit_model::Result<(CollectionDescription, Vec<TelemetryRecord>)>,
    asked: Asked,
}

/// What a collector without a budget of its own asks this read.
fn request(read: &CaptureRead, subject: CollectionSubject) -> CollectionRequest {
    let recipes = crate::mssql::declaration().recipes;
    let recipe = recipes.iter().find(|recipe| recipe.id == read.id).unwrap();
    match read.reader() {
        Reader::Declared(name) => name.visit(Question { recipe, subject }),
        _ => scheduled::request(recipe, subject),
    }
}

struct Question<'a> {
    recipe: &'a RecipeDescriptor,
    subject: CollectionSubject,
}

impl ReadVisitor for Question<'_> {
    type Output = CollectionRequest;

    fn point<R: PointRead>(self) -> CollectionRequest {
        scheduled::request(self.recipe, self.subject)
    }

    fn paged<R: PagedRead>(self) -> CollectionRequest {
        scheduled::request(self.recipe, self.subject)
    }

    fn selected<R: SelectedRead>(self) -> CollectionRequest {
        CollectionRequest {
            subject: self.subject,
            selection: crate::mssql::selections::about::<R>(R::recorded_target()),
            budget: CollectionBudget::default().intersection(&self.recipe.budget),
        }
    }
}

async fn play(read: &CaptureRead, server: &Recorded, lacks: Option<&Lacks>) -> Played {
    let request = request(read, server.subject.clone());
    let (provider, asked) = server.provider(lacks);
    let source = MssqlBinding::bind(provider).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    // As the host does. So a refusal names the right that the declaration has for it.
    let mut source = culprit_read::with_declared_rights(source, read.rights);
    let answer = AssertUnwindSafe(capture(source.as_mut(), &request)).catch_unwind().await;
    // The panic's own message says which answer the recording lacks.
    let answer = answer.unwrap_or_else(|_| panic!("{} can't be read from {:?}", read.id, server.product));
    assert_eq!(source.close().await, SourceShutdown::Quiescent, "{}", read.id);
    let asked = std::mem::take(&mut *asked.lock().unwrap());
    Played { answer, asked }
}

/// Each read of the table with its servers.
fn recorded() -> impl Iterator<Item = (&'static CaptureRead, Vec<Recorded>)> {
    DECLARED.iter().map(|read| (read, Recorded::of(read))).filter(|(_, servers)| !servers.is_empty())
}

fn coverage(capture: &CollectionDescription) -> &[StateSourceCoverage] {
    &capture.observation.snapshot().unwrap().sources
}

#[tokio::test]
async fn a_read_sends_what_it_declares_and_its_rows_keep_their_promises() {
    let mut wrong = Vec::new();
    for (read, servers) in recorded() {
        let id = read.id;
        let declared = read.sql.templates(&request(read, CollectionSubject::Database).budget).unwrap();
        let (mut sent, mut filled, mut masked) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for server in servers {
            let on = format!("{id} on {:?}", server.product);
            let played = play(read, &server, None).await;
            let (capture, records) = played.answer.unwrap_or_else(|error| panic!("{on}: {error:?}"));
            let sources: BTreeSet<_> = coverage(&capture).iter().map(|source| source.source.as_str()).collect();
            if sources != read.sources.iter().copied().collect() {
                wrong.push(format!("{on} reports {sources:?}"));
            }
            let mut asked = played.asked.sent;
            // Some statements are for a login that lacks the right to a part.
            for lacks in server.rights(read).iter().filter(|lacks| matches!(lacks.needed, Needed::ByAPart(_))) {
                asked.extend(play(read, &server, Some(lacks)).await.asked.sent);
            }
            for statement in asked.iter().filter(|statement| !declared.contains(statement)) {
                wrong.push(format!("{on} gets a statement that isn't declared:\n{statement}"));
            }
            sent.extend(asked);
            assert!(!records.is_empty(), "{on}: a recording without a row shows nothing");
            let mut keys = BTreeSet::new();
            for record in &records {
                let (source, key, _) = row(record);
                assert!(read.sources.contains(&source), "{on}: the row has another source: {source}");
                assert!(keys.insert(key), "{on}: two rows have the same key");
                let archived = record.validate_retained_native_row(&capture);
                assert!(archived.is_ok(), "{on}: the archive refuses its own row: {archived:?}");
                keeps_its_promises(&on, &server, record, &mut masked, &mut filled);
            }
        }
        for statement in declared.iter().filter(|statement| !sent.contains(*statement)) {
            wrong.push(format!("{id} declares a statement that no server is sent:\n{statement}"));
        }
        for place in masked.difference(&filled) {
            wrong.push(format!("{id} masks {place}, and no recording has a text there"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// The fact of a record, with its source and its key.
fn row(record: &TelemetryRecord) -> (&str, &str, &MssqlFact) {
    match record {
        TelemetryRecord::Operational(Observation {
            source,
            key,
            body: ObservationBody::Engine(EngineFact::Mssql(fact)),
            ..
        }) => (source.as_str(), key, fact),
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
            source,
            key,
            fact: ObjectDefinitionFact::Engine(EngineFact::Mssql(fact)),
            ..
        }) => (source, key, fact),
        other => panic!("a read of the table saved {other:?}"),
    }
}

/// `masked` gets the places that the row declares for a text of the customer, and `filled` those where it has one.
fn keeps_its_promises(
    on: &str,
    server: &Recorded,
    record: &TelemetryRecord,
    masked: &mut BTreeSet<&'static str>,
    filled: &mut BTreeSet<&'static str>,
) {
    let (_, key, fact) = row(record);
    let is_a_definition = matches!(record, TelemetryRecord::ObjectDefinition(_));
    let own_key = if is_a_definition { fact.definition_key() } else { fact.sample_key() };
    assert_eq!(own_key.unwrap(), key, "{on}: the row has another key");
    assert!(record.is_valid(), "{on}: its own row is invalid");
    let saved = serde_json::to_value(record).unwrap();
    let again: TelemetryRecord = serde_json::from_value(saved.clone()).unwrap();
    assert_eq!(serde_json::to_value(again).unwrap(), saved, "{on}: a saved row comes back as another one");

    let saved = serde_json::to_value(fact).unwrap();
    let texts = texts_in(&saved["data"]);
    let mut declared = DefinitionFields::new("");
    fact.record_definitions(&mut declared);
    let declared: BTreeSet<_> = declared.into_references().into_iter().map(|text| text.pointer.to_string()).collect();
    assert_eq!(declared, texts.keys().cloned().collect(), "{on}: the row declares other texts than it has");
    let places = fact.masked_places();
    let undeclared: Vec<_> = texts.keys().filter(|text| !places.iter().any(|place| is_at(place, text))).collect();
    assert!(undeclared.is_empty(), "{on}: the row has texts at {undeclared:?}, and its read declares none there");
    let asked = fact.asked_places();
    for place in places.into_iter().filter(|place| !asked.contains(place)) {
        masked.insert(place);
        assert!(server.said(CUSTOMER_VALUE), "{on}: CUSTOMER_VALUE has to be in the texts that the server answered");
        if texts.iter().any(|(at, text)| is_at(place, at) && text["state"] == "available") {
            filled.insert(place);
        }
    }
    // The decoder can have masked a text already. So each mask gets one that nobody has masked.
    let mut raw = saved;
    for place in fact.masked_places() {
        if let Some(text) = raw.pointer_mut(&format!("/data/{place}/text")) {
            *text = format!("N'{CUSTOMER_VALUE}'").into();
        }
    }
    let mut shown: MssqlFact = serde_json::from_value(raw).unwrap();
    let grammar = culprit_mssql_portable::PROFILE.grammar();
    if is_a_definition {
        shown.redact_definition(grammar).unwrap()
    } else {
        shown.redact_sample(grammar)
    }
    let shown = serde_json::to_string(&shown).unwrap();
    assert!(!shown.contains(CUSTOMER_VALUE), "{on} shows a customer's value: {shown}");
}

/// Whether the declared place is this one. [`culprit_mssql::reads::NestedTexts`] says what the stars in it are.
fn is_at(place: &str, pointer: &str) -> bool {
    let mut found = pointer.split('/').skip(1);
    for part in place.split('/') {
        if part == "**" {
            return ACTIVITY_TEXTS.contains(&found.collect::<Vec<_>>().join("/").as_str());
        }
        let fits = |at: &str| part == at || part == "*" && at.bytes().all(|digit| digit.is_ascii_digit());
        if !found.next().is_some_and(fits) {
            return false;
        }
    }
    found.next().is_none()
}

/// Every text of the customer in the saved row. Each one says in its state whether it's there.
fn texts_in(row: &Value) -> BTreeMap<String, &Value> {
    fn walk<'a>(value: &'a Value, at: String, found: &mut BTreeMap<String, &'a Value>) {
        match value {
            Value::Object(fields) => {
                let available = fields.contains_key("sha256") && fields.contains_key("redaction_version");
                let unavailable = fields.len() == 2
                    && fields.get("state").is_some_and(|state| state == "unavailable")
                    && fields.contains_key("reason");
                if available || unavailable {
                    found.insert(at.clone(), value);
                }
                for (name, value) in fields {
                    walk(value, format!("{at}/{name}"), found);
                }
            }
            Value::Array(values) => {
                for (position, value) in values.iter().enumerate() {
                    walk(value, format!("{at}/{position}"), found);
                }
            }
            _ => {}
        }
    }
    let mut found = BTreeMap::new();
    walk(row, String::new(), &mut found);
    found
}

/// A login that lacks a right leaves a gap that names it. An empty list would look like a healthy server, and an error that
/// ends the session would take the other reads with it.
#[tokio::test]
async fn a_missing_right_leaves_a_gap_that_names_it() {
    let (mut withheld, mut wrong) = (0, Vec::new());
    for (read, servers) in recorded() {
        let mut idle = BTreeSet::new();
        let mut needed = BTreeSet::new();
        let mut parts: Vec<_> = Tried::of(read.id).unwrap().parts.iter().collect();
        for server in servers {
            for lacks in server.rights(read) {
                let on = format!("{} on {:?} without {}", read.id, server.product, lacks.right);
                let played = play(read, &server, Some(&lacks)).await;
                if !played.asked.withheld {
                    idle.insert((server.product, lacks.right));
                    continue;
                }
                needed.insert((server.product, lacks.right.clone()));
                withheld += 1;
                if let Needed::ByAPart(part) = lacks.needed {
                    parts.retain(|other| !std::ptr::eq(*other, part));
                    let whole = Seen::in_answer(&play(read, &server, None).await.answer.unwrap());
                    let missing = match &played.answer {
                        Ok(answer) => parts::check(&whole, &Seen::in_answer(answer), part.lacks, &lacks.right),
                        Err(error) => vec![format!("fails with {error:?}, although only a part is missing")],
                    };
                    wrong.extend(missing.into_iter().map(|wrong| format!("{on} {wrong}")));
                    continue;
                }
                match played.answer {
                    Err(error) if !names(&error, &lacks) => wrong.push(format!("{on} fails with {error:?}")),
                    Err(error) if stops_remaining_reads(&error) => wrong.push(format!("{on} stops the other reads")),
                    // The host shows the refused read with its right. What its other sources answered would be lost.
                    Err(_) if matches!(lacks.needed, Needed::ByTheRead) && read.sources.len() > 1 => {
                        wrong.push(format!("{on} fails and loses its other sources"));
                    }
                    Err(_) => {}
                    Ok((capture, _)) => {
                        let gaps = coverage(&capture).iter().filter(|source| !source.complete_scope);
                        let gaps: Vec<_> = gaps.map(|source| source.missing_right.as_ref()).collect();
                        let named = |right: &Option<&MissingRight>| matches!(right, Some(MissingRight::Named { rights }) if has(rights, &lacks));
                        if gaps.is_empty() || !gaps.iter().all(named) {
                            wrong.push(format!("{on} reports {:?}", coverage(&capture)));
                        }
                    }
                }
            }
        }
        for (product, right) in idle.difference(&needed) {
            wrong.push(format!("{} on {product:?} declares {right}, and no statement needs it", read.id));
        }
        for part in parts {
            wrong.push(format!("{} declares a part, and no recorded server keeps it from a login: {part:?}", read.id));
        }
    }
    assert!(withheld > 0, "no read of the table needs a right");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// They leave out what the login may not see.
const OF_OBJECTS: [&str; 3] = ["sys.objects", "sys.tables", "sys.indexes"];

/// The server doesn't refuse these. So a read that depends on one and doesn't say so would just answer less.
#[tokio::test]
async fn a_read_declares_the_rights_that_the_server_does_not_refuse() {
    let mut wrong = Vec::new();
    for (read, servers) in recorded() {
        let budget = request(read, servers[0].subject.clone()).budget;
        let reads_objects = read.sql.templates(&budget).unwrap().iter().any(|sql| {
            sql.split(|letter: char| !letter.is_ascii_alphanumeric() && !"._".contains(letter))
                .any(|word| OF_OBJECTS.contains(&word))
        });
        let of_objects = |server: &Recorded| server.rights(read).iter().any(|lacks| lacks.right == Lacks::DEFINITION);
        if reads_objects && !servers.iter().any(of_objects) {
            wrong.push(format!("{} reads objects and doesn't declare {}", read.id, Lacks::DEFINITION));
        }
        for server in servers {
            let whole = play(read, &server, None).await;
            let seen = |played: Played| played.answer.as_ref().map(Seen::in_answer).ok();
            let undeclared = server.undeclared(read, &whole.asked.sent);
            let whole = seen(whole);
            for lacks in undeclared {
                if seen(play(read, &server, Some(&lacks)).await) != whole {
                    wrong.push(format!("{} on {:?} needs {}", read.id, server.product, lacks.right));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn names(error: &Error, lacks: &Lacks) -> bool {
    let refusal = error.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref());
    matches!(refusal, Some(SourceRefusal::MissingRight { rights }) if has(rights, lacks))
}

fn has(rights: &[String], lacks: &Lacks) -> bool {
    rights.iter().any(|right| right.contains(&lacks.right))
}
