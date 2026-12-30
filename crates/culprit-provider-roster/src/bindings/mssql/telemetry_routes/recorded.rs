//! Plays each read of SQL Server's table against the servers that its declaration recorded, opened as the host opens it, and
//! checks what every read has to keep. So a new read needs no test here.
mod asked;
mod parts;

use super::{scheduled::capture, *};
use crate::mssql::MssqlFact;
use asked::request;
use culprit_core::facts::EngineFact;
use culprit_model::{
    Error, Source, SourceState, StateSourceCoverage,
    coverage::MissingRight,
    error::{DatabaseFailure, SourceRefusal},
};
use culprit_mssql::{
    reads::{
        CUSTOMER_VALUE, Hidden, PagedRead, PartWithRights, PointRead, RECORDED_DATABASE, ReadVisitor, SelectedRead,
        Tried,
    },
    session::stops_remaining_reads,
    sources,
};
use culprit_mssql_provider::{
    capture_recipes::{CaptureRead, DECLARED, Reader},
    native_test_support::scripted::recorded::{Asked, Lacks, Needed, Product, Recorded, provider},
};
use culprit_protocol::{
    DefinitionFields, RecipePurpose, SampleHistoryHeader, activity::ACTIVITY_TEXTS,
    collector_fleet::IntervalDiscoveryRequest, own_rows::OwnStateRow,
};
use futures_util::FutureExt;
use parts::{Seen, found_out};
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

/// Who opens a read. Under the approval of a collector some reads also look at the load.
#[derive(Clone, Copy, Debug)]
enum OpenedBy {
    Somebody,
    ACollector,
}

/// Each server with everybody who can open the read there.
fn opened<'a>(read: &CaptureRead, servers: &'a [Recorded]) -> Vec<(&'a Recorded, OpenedBy)> {
    let is_scheduled = read.builtin_safety && read.purpose == RecipePurpose::Baseline;
    let by = |server: &Recorded| match is_scheduled && scheduled::is_approved(server) {
        true => &[OpenedBy::Somebody, OpenedBy::ACollector][..],
        false => &[OpenedBy::Somebody],
    };
    servers.iter().flat_map(|server| by(server).iter().map(move |&by| (server, by))).collect()
}

async fn play(
    read: &CaptureRead,
    request: &CollectionRequest,
    (server, opened_by): (&Recorded, OpenedBy),
    lacks: Option<&Lacks>,
) -> Played {
    let (provider, asked) = provider(server, lacks);
    let binding = MssqlBinding::bind(provider);
    let source = match opened_by {
        OpenedBy::Somebody => binding.telemetry_source(TelemetryRequest::Ordinary(request)),
        OpenedBy::ACollector => super::scheduled_source(&binding, request, &builtin_admission(request, || true)),
    };
    let source = source.unwrap_or_else(|error| panic!("{} of {:?} isn't opened: {error:?}", read.id, server.product));
    let intervals = match (opened_by, read.reader()) {
        (OpenedBy::ACollector, Reader::QueryHistory) => closed_intervals(&binding).await,
        _ => Ok(()),
    };
    // As the host does. So a refusal names the right that the declaration has for it.
    let mut source = culprit_read::with_declared_rights(source, read.rights);
    let answer = AssertUnwindSafe(async {
        intervals?;
        capture(source.as_mut(), request).await
    });
    let answer = answer.catch_unwind().await;
    // The panic's own message says which answer the recording lacks.
    let answer = answer.unwrap_or_else(|_| panic!("{} can't be read from {:?}", read.id, server.product));
    assert_eq!(source.close().await, SourceShutdown::Quiescent, "{}", read.id);
    let asked = std::mem::take(&mut *asked.lock().unwrap());
    Played { answer, asked }
}

/// Before a collector reads an interval, it asks which ones of a window are closed, here one a page.
async fn closed_intervals(binding: &MssqlBinding) -> culprit_model::Result<()> {
    let mut request = IntervalDiscoveryRequest {
        from: "2020-01-01T03:30:00Z".into(),
        until: "2020-01-01T05:00:00Z".into(),
        cursor: None,
        limit: 1,
        budget: CollectionBudget::default(),
    };
    for more in [true, false] {
        request.cursor = binding.telemetry_intervals(&request, None).await?.next_cursor;
        assert_eq!(request.cursor.is_some(), more);
    }
    Ok(())
}

/// Each read of the table with its servers.
fn recorded() -> impl Iterator<Item = (&'static CaptureRead, Vec<Recorded>)> {
    DECLARED.iter().map(|read| (read, Recorded::of(read)))
}

/// The sources of an answer. A read of sessions has one. A history that says nothing about its source has all that it was
/// asked for.
fn sources(capture: &CollectionDescription) -> Vec<(&str, Option<&StateSourceCoverage>)> {
    fn named(source: &StateSourceCoverage) -> (&str, Option<&StateSourceCoverage>) {
        (source.source.as_str(), Some(source))
    }
    if let Some(snapshot) = capture.observation.snapshot() {
        return snapshot.sources.iter().map(named).collect();
    }
    if let Some(sessions) = capture.observation.activity() {
        return vec![named(&sessions.coverage)];
    }
    match capture.observation.samples() {
        Some(SampleHistoryHeader::BoundedSource { coverage, .. }) => vec![named(coverage)],
        _ => vec![(capture.source.as_str(), None)],
    }
}

/// The record as an export and every report have it.
fn exported(on: &str, capture: &CollectionDescription, record: &TelemetryRecord) -> TelemetryRecord {
    let identity = CaptureIdentity { observation_id: "a-recorded-read".into(), revision: None };
    let exported = ExportedRecord::new(capture, &identity, record.clone());
    exported.unwrap_or_else(|error| panic!("{on}: its row can't be exported: {error:?}")).record
}

#[tokio::test]
async fn a_read_sends_what_it_declares_and_its_rows_keep_their_promises() {
    let mut wrong = Vec::new();
    for (read, servers) in recorded() {
        let id = read.id;
        let declared = read.sql.templates(&request(read, &servers[0]).await.budget).unwrap();
        let declared: Vec<_> = declared.iter().map(|sql| as_declared(sql)).collect();
        let (mut sent, mut filled, mut masked) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let all: BTreeSet<_> = read.sources.iter().copied().collect();
        let mut reported = BTreeSet::new();
        for (server, opened_by) in opened(read, &servers) {
            let on = format!("{id} on {:?} for {opened_by:?}", server.product);
            let request = request(read, server).await;
            let played = play(read, &request, (server, opened_by), None).await;
            let (capture, records) = played.answer.unwrap_or_else(|error| panic!("{on}: {error:?}"));
            let sources: BTreeSet<_> = sources(&capture).into_iter().map(|(source, _)| source.to_owned()).collect();
            // Each server has its own source for a history. A snapshot says also what it didn't get.
            let names_all = capture.observation.samples().is_none() && id != REPORTS_BY_PLATFORM;
            if names_all && !sources.iter().map(String::as_str).eq(all.iter().copied()) {
                wrong.push(format!("{on} reports {sources:?}"));
            }
            reported.extend(sources);
            let mut asked = played.asked.sent;
            // Some statements are for a login that lacks a right.
            for lacks in &server.rights(read) {
                asked.extend(play(read, &request, (server, opened_by), Some(lacks)).await.asked.sent);
            }
            let asked: Vec<_> = asked.iter().map(|sql| as_declared(sql)).collect();
            for statement in asked.iter().filter(|statement| !declared.contains(statement)) {
                wrong.push(format!("{on} gets a statement that isn't declared:\n{statement}"));
            }
            sent.extend(asked);
            let found_out = found_out(&capture).unwrap_or_default();
            // The read masks these texts before anybody else gets them.
            assert!(!found_out.to_string().contains(CUSTOMER_VALUE), "{on} shows a customer's value: {found_out}");
            // It needs no rows of its own if it has the texts of the requests that the earlier poll saw.
            let answers_the_poll = texts_in(&found_out).values().any(|text| text["state"] == "available");
            let has_none = |(_, source): &(&str, Option<&StateSourceCoverage>)| {
                source.is_some_and(|source| source.state == SourceState::NotApplicable)
            };
            let is_shown = !records.is_empty() || answers_the_poll || self::sources(&capture).iter().all(has_none);
            assert!(is_shown, "{on}: a recording without a row shows nothing");
            let mut keys = BTreeSet::new();
            for record in &records {
                let row = row(&capture, record);
                let is_declared = row.source.is_none_or(|source| read.sources.contains(&source));
                assert!(is_declared, "{on}: the row has another source: {:?}", row.source);
                assert!(keys.insert(row.key.clone()), "{on}: two rows have the same key");
                assert!(record.is_valid(), "{on}: its own row is invalid");
                let shown = serde_json::to_string(&exported(&on, &capture, record)).unwrap();
                assert!(!shown.contains(CUSTOMER_VALUE), "{on} exports a customer's value: {shown}");
                let archived = record.validate_retained_native_row(&capture);
                assert!(archived.is_ok(), "{on}: the archive refuses its own row: {archived:?}");
                let saved = serde_json::to_value(record).unwrap();
                let again: TelemetryRecord = serde_json::from_value(saved.clone()).unwrap();
                assert_eq!(serde_json::to_value(again).unwrap(), saved, "{on}: a saved row comes back as another one");
                let Some(fact) = row.fact else {
                    assert!(!matches!(read.reader(), Reader::Declared(_)), "{on} saved {record:?}");
                    masks_its_texts(&on, server, record, &saved);
                    continue;
                };
                match row.kept_as.key(fact) {
                    Some(own) => assert_eq!(own, row.key, "{on}: the row has another key"),
                    // Other reads fill this fact too, so their captures give it its key.
                    None => assert!(!fact.is_of_a_read(), "{on}: the row has no key"),
                }
                let mut others = KeptAs::ALL.into_iter().filter(|way| *way != row.kept_as);
                let is_kept_once = others.all(|way| way.key(fact).is_none());
                assert!(is_kept_once, "{on}: the archive would also take the row as something else");
                keeps_its_promises(&on, server, &row, &mut masked, &mut filled);
            }
        }
        if !reported.iter().map(String::as_str).eq(all.iter().copied()) {
            wrong.push(format!("{id} declares {all:?}, and its servers report {reported:?}"));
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

/// Its snapshot names only the sources of its own platform, so its servers report them together.
const REPORTS_BY_PLATFORM: &str = "mssql.replication";

/// Some statements compare the number of their database before they read. The declaration has them for the first one, and
/// then the mark with the hash of their text is another one too.
fn as_declared(sql: &str) -> String {
    const OF_THE_FIRST: &str = "database_id<>1 THROW";
    let sql = sql.replace(&format!("database_id<>{RECORDED_DATABASE} THROW"), OF_THE_FIRST);
    if !sql.contains(OF_THE_FIRST) {
        return sql;
    }
    let mut parts = sql.split("/* culprit:template:");
    let beginning = parts.next().unwrap_or_default().to_owned();
    parts.fold(beginning, |text, part| text + part.split_once(" */").map_or(part, |(_, rest)| rest))
}

struct Row<'a> {
    /// `None` if the row doesn't say from which source of its capture it is.
    source: Option<&'a str>,
    key: String,
    /// `None` if the row is in the form that every engine has, such as a session or a counter.
    fact: Option<&'a MssqlFact>,
    kept_as: KeptAs,
}

/// What the archive takes the row as.
#[derive(Clone, Copy, PartialEq)]
enum KeptAs {
    Sample,
    Definition,
    /// What the database says of its tuning.
    State,
}

impl KeptAs {
    const ALL: [Self; 3] = [Self::Sample, Self::Definition, Self::State];

    /// `None` if the archive wouldn't take the row as this.
    fn key(self, fact: &MssqlFact) -> Option<String> {
        match self {
            Self::Sample => fact.sample_key().ok(),
            Self::Definition => fact.definition_key().ok(),
            Self::State => fact.state_row_key(),
        }
    }
}

fn row<'a>(capture: &'a CollectionDescription, record: &'a TelemetryRecord) -> Row<'a> {
    match record {
        TelemetryRecord::Activity(session) => {
            // A capture lists a session once, and each of its requests once, so these two find the row again. The whole
            // native key has the transaction too. A login without the right to see transactions gets the same session
            // without it, and with that key the test would take it for another one.
            let key = serde_json::to_string(&(&session.key.session, &session.key.request)).unwrap();
            Row { source: Some(&capture.source), key, fact: None, kept_as: KeptAs::Sample }
        }
        TelemetryRecord::Operational(Observation { source, key, body, .. }) => {
            let fact = match body {
                ObservationBody::Engine(EngineFact::Mssql(fact)) => Some(fact),
                _ => None,
            };
            Row { source: Some(source.as_str()), key: key.clone(), fact, kept_as: KeptAs::Sample }
        }
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
            source,
            key,
            fact: ObjectDefinitionFact::Engine(EngineFact::Mssql(fact)),
            ..
        }) => Row { source: Some(source), key: key.clone(), fact: Some(fact), kept_as: KeptAs::Definition },
        TelemetryRecord::Tuning(state) => {
            let EngineFact::Mssql(fact) = state.fact() else { panic!("another engine has the row {record:?}") };
            Row { source: Some(&state.source), key: state.key(), fact: Some(fact), kept_as: KeptAs::State }
        }
        TelemetryRecord::Replication(replica) => {
            let key = format!("{:?}", record.native_identity());
            Row { source: Some(&replica.source), key, fact: None, kept_as: KeptAs::Sample }
        }
        // Counters, histories and other rows that every engine has. No right changes their name, so the whole native key
        // counts, which is also the one in an export.
        other => {
            let key = format!("{:?}", other.native_identity());
            Row { source: None, key, fact: None, kept_as: KeptAs::Sample }
        }
    }
}

/// The reader of a row that every engine has masks its texts itself, so nobody has to do it later.
fn masks_its_texts(on: &str, server: &Recorded, record: &TelemetryRecord, saved: &Value) {
    assert!(!saved.to_string().contains(CUSTOMER_VALUE), "{on} shows a customer's value: {saved}");
    let is_a_session = matches!(record, TelemetryRecord::Activity(_));
    for (at, text) in texts_in(&saved["data"]) {
        assert!(!is_a_session || is_at("**", &at), "{on}: the row has a text at {at}, and no request has one there");
        let said = text["state"] != "available" || server.said(CUSTOMER_VALUE);
        assert!(said, "{on}: CUSTOMER_VALUE has to be in the texts that the server answered");
    }
}

/// `masked` gets the places that the row declares for a text of the customer, and `filled` those where it has one.
fn keeps_its_promises(
    on: &str,
    server: &Recorded,
    row: &Row<'_>,
    masked: &mut BTreeSet<&'static str>,
    filled: &mut BTreeSet<&'static str>,
) {
    let fact = row.fact.unwrap();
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
    if row.kept_as == KeptAs::Definition {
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
        let mut found = BTreeMap::new();
        let mut never_played: Vec<_> = Tried::of(read).parts.iter().collect();
        for (server, opened_by) in opened(read, &servers) {
            // Both answers are to one question.
            let request = request(read, server).await;
            let whole = play(read, &request, (server, opened_by), None).await.answer.unwrap();
            for lacks in server.rights(read) {
                let on = format!("{} on {:?} for {opened_by:?} without {}", read.id, server.product, lacks.right);
                let played = play(read, &request, (server, opened_by), Some(&lacks)).await;
                // A statement can ask for something that the read doesn't keep. Without it the answer is still the whole one.
                let is_whole =
                    played.answer.as_ref().is_ok_and(|answer| Seen::in_answer(answer) == Seen::in_answer(&whole));
                if !played.asked.withheld || is_whole && !matches!(lacks.needed, Needed::ByParts(_)) {
                    idle.insert((server.product.with_the_same_rights(), lacks.right));
                    continue;
                }
                needed.insert((server.product.with_the_same_rights(), lacks.right.clone()));
                withheld += 1;
                if let Needed::ByParts(parts) = &lacks.needed {
                    never_played.retain(|other| !parts.iter().any(|part| std::ptr::eq(*other, *part)));
                    let whole = Seen::in_answer(&whole);
                    let declared: Vec<_> = parts.iter().flat_map(|part| part.lacks).copied().collect();
                    let missing = match &played.answer {
                        Ok(answer) => {
                            let (missing, wrong) =
                                parts::check(&whole, &Seen::in_answer(answer), &declared, &lacks.right);
                            let at = (server.product.with_the_same_rights(), lacks.right.clone());
                            let (_, seen) = found.entry(at).or_insert_with(|| (declared, BTreeSet::new()));
                            seen.extend(missing);
                            wrong
                        }
                        Err(error) => vec![format!("fails with {error:?}, although only a part is missing")],
                    };
                    wrong.extend(missing.into_iter().map(|wrong| format!("{on} {wrong}")));
                    continue;
                }
                match played.answer {
                    Err(error) if !names(&error, &lacks) => wrong.push(format!("{on} fails with {error:?}")),
                    Err(error) if is_bare(&error) => wrong.push(format!("{on} only says {:?}", error.message)),
                    Err(error) if stops_remaining_reads(&error) => wrong.push(format!("{on} stops the other reads")),
                    // The host shows the refused read with its right. What its other sources answered would be lost.
                    Err(_) if matches!(lacks.needed, Needed::ByTheRead) && sources(&whole.0).len() > 1 => {
                        wrong.push(format!("{on} fails and loses its other sources"));
                    }
                    Err(_) => {}
                    Ok((capture, _)) => {
                        let sources: Vec<_> = sources(&capture).into_iter().filter_map(|(_, source)| source).collect();
                        // Some sources never claim to be complete. They only have to name the right if it costs something.
                        let before = self::sources(&whole.0);
                        let is_the_same = |gap: &StateSourceCoverage| {
                            before.iter().filter_map(|(_, source)| *source).any(|source| source == gap)
                        };
                        let gaps = sources.iter().filter(|source| !source.complete_scope && !is_the_same(source));
                        let gaps: Vec<_> = gaps.map(|source| source.missing_right.as_ref()).collect();
                        let named = |right: &Option<&MissingRight>| matches!(right, Some(MissingRight::Named { rights }) if has(rights, &lacks));
                        if gaps.is_empty() || !gaps.iter().all(named) {
                            wrong.push(format!("{on} reports {sources:?}"));
                        }
                    }
                }
            }
        }
        for ((product, right), (declared, seen)) in &found {
            for lacking in parts::still_there(declared, seen) {
                wrong.push(format!("{} on {product:?} without {right} still has {lacking:?}", read.id));
            }
        }
        for (product, right) in idle.difference(&needed) {
            wrong.push(format!("{} on {product:?} declares {right}, and no statement needs it", read.id));
        }
        for part in never_played {
            wrong.push(format!("{} declares a part, and no recorded server keeps it from a login: {part:?}", read.id));
        }
    }
    assert!(withheld > 0, "no read of the table needs a right");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What a database in an elastic pool shows only to a role on the server, as Microsoft's page of each view says. It's the
/// same on Basic, S0 and S1.
static CLOSED_IN_A_POOL: PartWithRights = PartWithRights {
    rights: &[],
    hides: &[
        Hidden::View("sys.dm_db_log_space_usage"),
        Hidden::View("sys.dm_os_tasks"),
        Hidden::View("sys.dm_tran_session_transactions"),
        Hidden::View("sys.dm_tran_persistent_version_store_stats"),
    ],
    lacks: &[],
};

#[tokio::test]
async fn in_a_pool_a_login_with_rights_on_the_database_alone_misses_four_sources_and_learns_the_role() {
    const READER: &str = "##MS_ServerStateReader##";
    const PERFORMANCE_READER: &str = "##MS_ServerPerformanceStateReader##";
    let lacks = Lacks { right: READER.into(), needed: Needed::ByParts(vec![&CLOSED_IN_A_POOL]), has: vec![] };
    let closed = [
        ("mssql.cleanup", vec![&sources::OPEN_TRANSACTIONS, &sources::PERSISTENT_VERSION_STORE]),
        (
            "mssql.operational",
            vec![
                &sources::LOG_CAPACITY,
                &sources::WORKER_QUEUE,
                &sources::OPEN_TRANSACTIONS,
                &sources::PERSISTENT_VERSION_STORE,
            ],
        ),
    ];
    for (id, closed) in closed {
        let (read, servers) = recorded().find(|(read, _)| read.id == id).unwrap();
        let pools: Vec<_> = servers.into_iter().filter(|server| server.product == Product::ElasticPool).collect();
        assert!(!pools.is_empty(), "{id}");
        for (server, opened_by) in opened(read, &pools) {
            let request = request(read, server).await;
            let whole = play(read, &request, (server, opened_by), None).await.answer.unwrap();
            let (capture, records) = play(read, &request, (server, opened_by), Some(&lacks)).await.answer.unwrap();
            let seen = self::sources(&capture);
            for ((name, source), (_, before)) in seen.iter().zip(self::sources(&whole.0)) {
                let source = source.unwrap();
                if !closed.iter().any(|closed| closed.name == *name) {
                    assert_eq!(Some(source), before, "{id}: {name} needs no role");
                    continue;
                }
                assert_eq!((source.state, source.complete_scope), (SourceState::Unavailable, false), "{id}: {name}");
                let told = source.missing_rows_message().unwrap().render();
                assert!(told.contains(READER), "{id}: {told}");
                let either_does = *name == sources::PERSISTENT_VERSION_STORE.name;
                assert_eq!(told.contains(PERFORMANCE_READER), either_does, "{id}: {told}");
            }
            let has_a_row = |source: &Source, records: &[TelemetryRecord]| {
                records.iter().any(
                    |record| matches!(record, TelemetryRecord::Operational(row) if row.source.as_str() == source.name),
                )
            };
            for source in &closed {
                assert!(has_a_row(source, &whole.1) && !has_a_row(source, &records), "{id}: {}", source.name);
            }
            assert_eq!(whole.1.len() - records.len(), closed.len(), "{id}: every other row is there");
        }
    }
}

/// They leave out what the login may not see.
const OF_OBJECTS: [&str; 3] = ["sys.objects", "sys.tables", "sys.indexes"];

/// The server doesn't refuse these. So a read that depends on one and doesn't say so would just answer less.
#[tokio::test]
async fn a_read_declares_the_rights_that_the_server_does_not_refuse() {
    let mut wrong = Vec::new();
    for (read, servers) in recorded() {
        let budget = request(read, &servers[0]).await.budget;
        let reads_objects = read.sql.templates(&budget).unwrap().iter().any(|sql| {
            sql.split(|letter: char| !letter.is_ascii_alphanumeric() && !"._".contains(letter))
                .any(|word| OF_OBJECTS.contains(&word))
        });
        let of_objects = |server: &Recorded| server.rights(read).iter().any(|lacks| lacks.right == Lacks::DEFINITION);
        if reads_objects && !servers.iter().any(of_objects) {
            wrong.push(format!("{} reads objects and doesn't declare {}", read.id, Lacks::DEFINITION));
        }
        for server in servers {
            let request = request(read, &server).await;
            let whole = play(read, &request, (&server, OpenedBy::Somebody), None).await;
            let seen = |played: Played| played.answer.as_ref().map(Seen::in_answer).ok();
            let undeclared = server.undeclared(read, &whole.asked.sent);
            let whole = seen(whole);
            for lacks in undeclared {
                if seen(play(read, &request, (&server, OpenedBy::Somebody), Some(&lacks)).await) != whole {
                    wrong.push(format!("{} on {:?} needs {}", read.id, server.product, lacks.right));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Whether it says only that the server refused something. Nobody knows then what to do about it.
pub(in crate::bindings::mssql) fn is_bare(error: &Error) -> bool {
    let native_code = error.diagnostic().and_then(|diagnostic| diagnostic.native_code());
    error.message == Error::database(error.code, DatabaseFailure::Permission, native_code).message
}

fn names(error: &Error, lacks: &Lacks) -> bool {
    let refusal = error.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref());
    matches!(refusal, Some(SourceRefusal::MissingRight { rights }) if has(rights, lacks))
}

fn has(rights: &[String], lacks: &Lacks) -> bool {
    rights.iter().any(|right| right.contains(&lacks.right))
}
