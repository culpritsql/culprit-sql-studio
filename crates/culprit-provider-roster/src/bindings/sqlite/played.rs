//! Reads the example file of each declared read, opened as the host opens it, and checks what every read has to keep. So a
//! new read needs no test here.
use super::tests::{Fixture, generous_metadata_budget};
use culprit_core::{Observation, ObservationBody, facts::EngineFact, telemetry::*};
use culprit_model::{CaptureIdentity, Result, SourceState, error_detail::CollectionStop, redact::HiddenValues};
use culprit_protocol::{
    CollectionSubject, DefinitionFields, SourceDomain, SourceShutdown,
    declared_reads::test_support::{Answered, Decisions, PlayedRow, Promises},
    own_rows::test_support::NoRows,
    redact::FactShareDisposition,
    required_answers::RequiredAnswers,
};
use culprit_sqlite_knowledge::reads::{READS, Read};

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

fn as_played<'a>(capture: &CollectionDescription, record: &'a TelemetryRecord) -> PlayedRow<'a, TelemetryRecord> {
    PlayedRow {
        key: format!("{:?}", record.native_identity()),
        record,
        is_valid: record.is_valid(),
        is_kept: record.validate_retained_native_row(capture).is_ok(),
        exported: exported(capture, record).ok(),
    }
}

fn answered(capture: &CollectionDescription, records: &[TelemetryRecord]) -> Answered {
    Answered::new(&capture.observation.snapshot().unwrap().sources, records)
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
async fn play(read: &'static Read, decisions: &mut Decisions) -> Vec<String> {
    let example = read.dataset.example();
    let (mut promises, mut wrong) = (Promises::default(), Vec::new());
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
        Err(error) => {
            promises.capture::<TelemetryRecord>(read.id, Err(&error), read.max_rows);
            return promises.finish(read.id);
        }
    };
    let standby = file.that_nobody_may_write(async || self::capture(&file, &request).await).await;
    let copy = standby.map(|(capture, records)| answered(&capture, &records));
    promises.on_standby(read.id, read.on_standby, Ok(&answered(&capture, &records)), copy.as_ref());
    let sources: Vec<_> = capture.observation.snapshot().unwrap().sources.iter().collect();
    let has_source = sources.len() == 1 && sources[0].source == read.source;
    check(has_source, "its capture has another source");
    check(sources[0].state == SourceState::Collected, "its example has no such source");
    let captured = serde_json::to_value((&capture, &records)).unwrap();
    decisions.played(read.id, read.dataset.saves(), example, vec![captured]);
    let rows: Vec<_> = records.iter().map(|record| as_played(&capture, record)).collect();
    promises.capture(read.id, Ok(&rows), read.max_rows);
    for (row, fact) in records.iter().filter_map(own) {
        check(row.source.as_str() == read.source, "its row has another source");
        let shared = RequiredAnswers::<NoRows>::withdraw_for_sharing(&mut fact.clone(), &mut HiddenValues::default());
        check(matches!(shared, FactShareDisposition::OutsideSnapshot), "a shared report has its row");
        let mut recorded = DefinitionFields::new("");
        RequiredAnswers::<NoRows>::record_definitions(fact, &mut recorded);
        promises.keeps(read.id, &row.key, fact, recorded, |fact| {
            let raw = Observation::engine_sample(read.source, row.key.clone(), fact.clone().into());
            // If it can't be exported, that was said above.
            if let Ok(shown) = exported(&capture, &TelemetryRecord::Operational(raw)) {
                *fact = own(&shown).unwrap().1.clone();
            }
        });
    }
    wrong.extend(promises.finish(read.id));
    wrong
}

#[tokio::test]
async fn the_rows_of_a_declared_read_keep_their_promises() {
    let (mut wrong, mut decisions) = (Vec::new(), Decisions::default());
    for read in READS {
        wrong.extend(play(read, &mut decisions).await);
    }
    wrong.extend(decisions.broken(READS.iter().map(|read| read.id)));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
