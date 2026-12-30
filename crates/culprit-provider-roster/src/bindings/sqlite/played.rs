//! Reads the example file of each declared read, opened as the host opens it, and checks what every read has to keep. So a
//! new read needs no test here.
use super::tests::{Fixture, generous_metadata_budget};
use culprit_core::{Observation, ObservationBody, facts::EngineFact, telemetry::*};
use culprit_model::{CaptureIdentity, Result, SourceState, error_detail::CollectionStop};
use culprit_protocol::{
    CollectionSubject, DefinitionFields, SourceDomain, SourceShutdown,
    declared_reads::test_support::{CUSTOMER_VALUE, Promises},
    own_rows::test_support::NoRows,
    required_answers::RequiredAnswers,
};
use culprit_sqlite_knowledge::reads::{READS, Read};
use std::collections::BTreeSet;

type Captured = (CollectionDescription, Vec<TelemetryRecord>);

async fn capture(file: &Fixture, request: &CollectionRequest) -> Result<Captured> {
    let mut source = file.source(request);
    let captured = drain(source.as_mut(), request).await;
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    captured
}

async fn drain(source: &mut TelemetrySource, request: &CollectionRequest) -> Result<Captured> {
    let description = source.describe().await?;
    description.matches_request(request)?;
    let mut records = Vec::new();
    for &stream in BuiltinCaptureFiles::source_streams(request) {
        let mut cursor = None;
        loop {
            match source.read_page(stream, cursor.as_deref()).await? {
                CollectionRead::Page { next_cursor, records: page } => {
                    records.extend(page);
                    cursor = next_cursor;
                }
                CollectionRead::Stopped(reason) => return Err(reason.error()),
            }
            if cursor.is_none() {
                break;
            }
        }
    }
    let settled = description.completed(source.finish().await?)?;
    settled.map(|settled| (settled, records)).ok_or_else(|| CollectionStop::SourceChanged.error())
}

/// The record as an export and every report have it.
fn exported(capture: &CollectionDescription, record: &TelemetryRecord) -> Result<TelemetryRecord> {
    let identity = CaptureIdentity { observation_id: "an-example".into(), revision: None };
    ExportedRecord::new(capture, &identity, record.clone()).map(|exported| exported.record)
}

/// The fact of a dataset that only SQLite has.
fn own(record: &TelemetryRecord) -> Option<(&Observation, &culprit_sqlite_knowledge::evidence::SqliteFact)> {
    match record {
        TelemetryRecord::Operational(row) => match &row.body {
            ObservationBody::Engine(EngineFact::Sqlite(fact)) => Some((row, fact)),
            _ => None,
        },
        _ => None,
    }
}

/// Everything that is wrong with the read.
async fn play(read: &Read, example: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    let mut check = |holds: bool, what: &str| {
        if !holds {
            wrong.push(format!("{}: {what}", read.id));
        }
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(read.dataset.recorded()),
        budget: generous_metadata_budget(),
    };
    let file = Fixture::with(example);
    let (capture, records) = match self::capture(&file, &request).await {
        Ok(captured) => captured,
        Err(error) => return vec![format!("{}: its example can't be read: {error:?}", read.id)],
    };
    let standby = file.that_nobody_may_write(async || self::capture(&file, &request).await).await;
    let answers = standby.is_ok_and(|(_, answered)| answered == records);
    check(answers == read.on_standby.answers(), "a file that nobody may write to answers otherwise");
    let sources: Vec<_> = capture.observation.snapshot().unwrap().sources.iter().collect();
    let has_source = sources.len() == 1 && sources[0].source == read.source;
    check(has_source, "its capture has another source");
    check(sources[0].state == SourceState::Collected, "its example has no such source");
    check(records.len() > 1 || read.max_rows == 1, "its example has to show how two rows differ");
    let (mut keys, mut promises) = (BTreeSet::new(), Promises::default());
    for record in &records {
        check(record.is_valid(), "its own row is invalid");
        check(keys.insert(format!("{:?}", record.native_identity())), "two rows have the same key");
        check(record.validate_retained_native_row(&capture).is_ok(), "the archive refuses its own row");
        let saved = serde_json::to_value(record).unwrap();
        let again = serde_json::from_value::<TelemetryRecord>(saved.clone());
        let is_same = again.is_ok_and(|again| serde_json::to_value(again).unwrap() == saved);
        check(is_same, "a saved row comes back as another one");
        let Ok(shown) = exported(&capture, record) else {
            check(false, "its row can't be exported");
            continue;
        };
        let hides = !serde_json::to_string(&shown).unwrap().contains(CUSTOMER_VALUE);
        check(hides, "an exported row shows a customer's value");
        let Some((row, fact)) = own(record) else { continue };
        check(row.source.as_str() == read.source, "its row has another source");
        let mut recorded = DefinitionFields::new("");
        RequiredAnswers::<NoRows>::record_definitions(fact, &mut recorded);
        promises.keeps(read.id, &row.key, fact, recorded, |fact| {
            let raw = Observation::engine_sample(read.source, row.key.clone(), fact.clone().into());
            let shown = exported(&capture, &TelemetryRecord::Operational(raw)).unwrap();
            *fact = own(&shown).unwrap().1.clone();
        });
    }
    wrong.extend(promises.finish(read.id));
    wrong
}

#[tokio::test]
async fn the_rows_of_a_declared_read_keep_their_promises() {
    let (mut played, mut wrong) = (0, Vec::new());
    for read in READS {
        if let Some(example) = read.dataset.example() {
            played += 1;
            wrong.extend(play(read, example).await);
        }
    }
    assert!(played > 0 && wrong.is_empty(), "{}", wrong.join("\n"));
}
