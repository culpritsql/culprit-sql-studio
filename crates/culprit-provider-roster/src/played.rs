//! What a declared read has to keep once its host has opened it on a server that answers with the read's own recording. The
//! tests of each engine play all reads of their table. So a new read needs no test here.
use culprit_core::{Observation, ObservationBody, facts::EngineFact, telemetry::*};
use culprit_model::{CaptureIdentity, Result, StateSourceCoverage, error_detail::CollectionStop, redact::HiddenValues};
use culprit_protocol::{
    DefinitionFields, SourceDomain as _, SourceShutdown,
    declared_reads::{
        RowsOfReads,
        test_support::{Answered, PlayedRow, Promises},
    },
    own_rows::test_support::NoRows,
    redact::FactShareDisposition,
    required_answers::RequiredAnswers,
};
use serde::{Serialize, de::DeserializeOwned};

pub(crate) type Captured = (CollectionDescription, Vec<TelemetryRecord>);

/// Everything that the source gives the collector, which then closes it.
pub(crate) async fn capture(mut source: Box<TelemetrySource>, request: &CollectionRequest) -> Result<Captured> {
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

pub(crate) fn sources(capture: &CollectionDescription) -> &[StateSourceCoverage] {
    match (capture.observation.snapshot(), capture.observation.activity(), &capture.observation) {
        (Some(snapshot), ..) => &snapshot.sources,
        (_, Some(sessions), _) => std::slice::from_ref(&sessions.coverage),
        // It says how far back it goes instead.
        (.., SourceObservation::EventHistory { .. }) => &[],
        _ => panic!("the capture says nothing about its sources: {capture:?}"),
    }
}

/// What the capture says of itself, to compare it with that of another server.
pub(crate) fn answered((capture, records): &Captured) -> Answered {
    Answered::new(sources(capture), records)
}

/// The fact of a row that only one engine has.
fn own<Fact>(
    record: &TelemetryRecord,
    of_the_engine: fn(&EngineFact) -> Option<&Fact>,
) -> Option<(&Observation, &Fact)> {
    let TelemetryRecord::Operational(row) = record else { return None };
    let ObservationBody::Engine(fact) = &row.body else { return None };
    Some((row, of_the_engine(fact)?))
}

fn stays(shared: &FactShareDisposition) -> bool {
    !matches!(shared, FactShareDisposition::OutsideSnapshot)
}

/// `most` is how many rows the read can have at most, and `sources` are the ones that it declares.
pub(crate) fn keeps_its_promises<Fact>(
    promises: &mut Promises,
    on: &str,
    (capture, records): &Captured,
    (sources, most): (&[&str], u32),
    of_the_engine: fn(&EngineFact) -> Option<&Fact>,
) where
    Fact: RowsOfReads + RequiredAnswers<NoRows> + Clone + Serialize + DeserializeOwned,
    EngineFact: From<Fact>,
{
    let rows: Vec<_> = records.iter().map(|record| as_played(capture, record)).collect();
    promises.capture(on, Ok(&rows), most);
    for (row, fact) in records.iter().filter_map(|record| own(record, of_the_engine)) {
        if !sources.contains(&row.source.as_str()) {
            promises.broken.push(format!("{on}: its row has the source {}", row.source.as_str()));
        }
        let (mut given, mut alone) = (fact.clone(), fact.clone());
        let shared = RequiredAnswers::<NoRows>::withdraw_for_sharing(&mut given, &mut HiddenValues::default());
        let declared = alone.read_row_mut().map(|row| row.share(&mut HiddenValues::default()));
        if declared.is_some_and(|declared| stays(&declared) != stays(&shared)) {
            promises.broken.push(format!("{on}: a shared report doesn't do with its row what the row says"));
        }
        let mut recorded = DefinitionFields::new("");
        RequiredAnswers::<NoRows>::record_definitions(fact, &mut recorded);
        promises.keeps(on, &row.key, fact, recorded, |fact| {
            let raw = Observation::engine_sample(row.source.clone(), row.key.clone(), fact.clone().into());
            // If it can't be exported, that was said above.
            if let Ok(shown) = exported(capture, &TelemetryRecord::Operational(raw)) {
                *fact = own(&shown, of_the_engine).unwrap().1.clone();
            }
        });
    }
}
