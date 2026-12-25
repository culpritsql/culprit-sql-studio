//! Write what an engine reads out of a saved capture into a scan. The engine says what belongs to which place. Nothing
//! but this file writes there.
use super::{Result, invalid};
use crate::{
    NativeSnapshotFacts, Observation, Pressure, SnapshotDraft,
    evidence::NativeProjection,
    facts::EngineFact,
    telemetry::{
        CollectionDescription, NativeDataset, SnapshotDataset, SourceObservation, TelemetryRecord,
        checked_wait_counters,
    },
};
use culprit_evidence::original_projection::{
    coverage::RetainedCoverage,
    finding::OperationalEvidence,
    state::{CapturedRows, record_sources},
};
use culprit_model::locate_error;
use culprit_protocol::{
    saved_scan::{DatabaseWaits, MeasuredRow, SavedCapture, SavedScans, ScanParts, ScanRead, ScanSources},
    wait_semantics::{WaitCounterObservation, counters::WaitCounterRead},
};

/// An engine's saved captures, without the type of its facts.
pub trait SavedCaptures: Send + Sync {
    /// Whether a scan without a server can use a capture of this dataset on its own.
    fn reads(&self, dataset: SnapshotDataset) -> bool;
    fn write(
        &self,
        dataset: SnapshotDataset,
        original: &NativeProjection<'_>,
        snapshot: &mut SnapshotDraft,
        measured: &mut OperationalEvidence,
    ) -> Result<()>;
}

/// Where an engine's facts and datasets stand in the unions of this package.
pub(crate) struct Host<Own: SavedScans<CollectionDescription, Observation>> {
    pub fact: fn(&EngineFact) -> Option<&Own>,
    pub dataset: fn(NativeDataset) -> Option<Own::Dataset>,
}

type Recorded<Own> = <Own as SavedScans<CollectionDescription, Observation>>::Recorded;
type Read<Own> = ScanRead<Own, CollectionDescription, Observation, Recorded<Own>>;

impl<Own: SavedScans<CollectionDescription, Observation>> Host<Own> {
    fn read(&self, dataset: SnapshotDataset) -> Option<Read<Own>> {
        Own::read_for_scan(dataset.try_map_native(self.dataset)?)
    }
}

impl<Own> SavedCaptures for Host<Own>
where
    Own: SavedScans<CollectionDescription, Observation>,
    EngineFact: From<Own>,
    NativeSnapshotFacts: From<Recorded<Own>>,
{
    fn reads(&self, dataset: SnapshotDataset) -> bool {
        self.read(dataset).is_some()
    }

    fn write(
        &self,
        dataset: SnapshotDataset,
        original: &NativeProjection<'_>,
        snapshot: &mut SnapshotDraft,
        measured: &mut OperationalEvidence,
    ) -> Result<()> {
        match self.read(dataset).ok_or_else(|| locate_error!(invalid()))? {
            ScanRead::Rows(explain) => {
                let source = original.source();
                let scope = match &source.observation {
                    SourceObservation::Snapshot { header: None, scope: Some(fact), .. } => (self.fact)(fact),
                    _ => None,
                };
                let rows = CapturedRows::<Observation>::verified_points(original)?;
                let capture = SavedCapture { source, scope, rows, complete: original.is_read_complete() };
                write_parts(explain(&capture)?, &capture, snapshot, measured)
            }
            ScanRead::Waits(explain) => write_waits(explain, original, snapshot, measured),
        }
    }
}

fn write_parts<Own>(
    parts: ScanParts<Own, Recorded<Own>>,
    capture: &SavedCapture<'_, Own, CollectionDescription, Observation>,
    snapshot: &mut SnapshotDraft,
    measured: &mut OperationalEvidence,
) -> Result<()>
where
    Own: SavedScans<CollectionDescription, Observation>,
    EngineFact: From<Own>,
    NativeSnapshotFacts: From<Recorded<Own>>,
{
    let ScanParts { sources, oldest_transaction, spaces, upkeep, facts, recorded, measured: rows } = parts;
    match sources {
        ScanSources::Explained(outcomes) => {
            for outcome in outcomes {
                RetainedCoverage::record(&mut snapshot.sources, outcome);
            }
        }
        ScanSources::AsRead => {
            let header = capture.source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
            let names = capture.rows().map(|row| row.source.as_str());
            record_sources(&mut snapshot.sources, &header.sources, names, capture.complete)?;
        }
    }
    if let Some(oldest) = oldest_transaction {
        snapshot.pressure.get_or_insert_with(Pressure::default).oldest_transaction = Some(oldest);
    }
    if let Some(spaces) = spaces {
        snapshot.set_spaces(spaces);
    }
    for fact in facts {
        snapshot.set_own_fact(fact.into())?;
    }
    if let Some(recorded) = recorded {
        snapshot.native = Some(recorded.into());
    }
    if let Some(reading) = upkeep {
        snapshot.posture_or_insert_default()?.record(reading);
        RetainedCoverage::record_posture(&mut snapshot.sources)?;
    }
    record_rows(rows, measured);
    Ok(())
}

fn write_waits(
    explain: fn(&WaitCounterRead<'_>, &[&WaitCounterObservation]) -> Result<DatabaseWaits>,
    original: &NativeProjection<'_>,
    snapshot: &mut SnapshotDraft,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let read = original
        .source()
        .retained_wait_counters(CapturedRows::from_original(original)?, original.is_read_complete())?;
    let rows = original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::WaitCounter(row) => Ok(row),
        _ => Err(locate_error!(invalid())),
    });
    let rows = rows.collect::<Result<Vec<_>>>()?;
    let checked = checked_wait_counters(&read, &snapshot.server.engine).ok_or_else(|| locate_error!(invalid()))?;
    let explained = explain(&checked, &rows)?;
    for outcome in culprit_checks::views::wait_counters::source_outcomes(&checked)? {
        RetainedCoverage::record(&mut snapshot.sources, outcome);
    }
    snapshot.waits = explained.waits;
    snapshot.pressure.get_or_insert_with(Pressure::default).native.wait_counters = Some(Box::new(read));
    record_rows(explained.measured, measured);
    Ok(())
}

fn record_rows(rows: Vec<MeasuredRow>, measured: &mut OperationalEvidence) {
    for (cause, position) in rows {
        measured.record(cause, position);
    }
}
