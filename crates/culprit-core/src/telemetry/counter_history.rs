//! Adjacent scheduled captures support exact native counter intervals. Each engine owns the meaning of its counters.
use super::{
    CollectionDescription, DiagnosticOriginalEvidence, DiagnosticOriginalRow, DiagnosticScope, DiagnosticSourceKind,
    ProviderIncident, ProviderIncidentSource, Result, SnapshotCaptureHeader, SnapshotDataset, SourceObservation,
    TelemetryRecord, diagnostic_original_source_kind,
};
use crate::ObservationBody;
use culprit_model::error_detail::CollectionStop;
pub use culprit_protocol::counter_history::counter_history_predecessors;
use culprit_protocol::{
    DiagnosticEvidenceRef, DiagnosticOriginals, StateSnapshotDescription, capture_digest,
    counter_history::{AdjacentCounters, CounterHistoryCapture, CounterHistoryFamily},
    own_histories::{HistoryCapture, HistoryRow},
    replication_pressure::replication_scope_complete,
};
use std::sync::Arc;

culprit_knowledge_roster::engine_histories! {
    ProviderIncidentSource find ProviderIncident;
    pub enum CounterHistorySeries, CounterReadings, CounterIncidentInterval<'a>
}

pub type CounterIncidentFrame = AdjacentCounters<DiagnosticSourceKind, CounterReadings>;

fn series_of(source: &CollectionDescription) -> Option<CounterHistorySeries> {
    let DiagnosticSourceKind::Provider(family) = diagnostic_original_source_kind(source)? else { return None };
    CounterHistorySeries::of(family)
}

/// Identify database-wide series even if the capture cannot establish the instance that executed it.
fn database_series(source: &CollectionDescription) -> Option<CounterHistorySeries> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None | Some(SnapshotCaptureHeader::Acquisition { .. }),
        scope: None,
    } = &source.observation
    else {
        return None;
    };
    if snapshot.dataset != SnapshotDataset::StatementCounters || !snapshot.is_valid() {
        return None;
    }
    CounterHistorySeries::of_unknown_server(&source.target, &source.source)
}

impl CounterHistoryCapture for CollectionDescription {
    type Dataset = SnapshotDataset;
    type Family = CounterHistorySeries;

    fn counter_history_family(&self) -> Option<Self::Family> {
        series_of(self)
    }

    fn counter_history_database_series(&self) -> Option<Self::Family> {
        database_series(self)
    }

    fn counter_history_snapshot(&self) -> Option<&StateSnapshotDescription<Self::Dataset>> {
        self.observation.snapshot()
    }

    fn same_counter_history_origin(&self, other: &Self) -> bool {
        self.target == other.target && self.source == other.source
    }

    fn same_counter_history_partition(&self, other: &Self) -> bool {
        self.partition == other.partition
    }
}

/// A raw digest read can interrupt an earlier comparison even when it could not identify the server.
pub fn counter_history_barrier(source: &CollectionDescription) -> bool {
    database_series(source).is_some() && !counter_history_source(source)
}

/// Digest heads share a database series across role or member changes so that the nearest incompatible
/// capture acts as a boundary. Other families retain their historical scope keys.
pub fn counter_history_series_key(source: &CollectionDescription, scope_id: &str) -> Result<String> {
    if let Some(series) = database_series(source) {
        return capture_digest(&(series.namespace(), &source.target));
    }
    let series = series_of(source).ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
    capture_digest(&(series.namespace(), scope_id))
}

pub fn counter_history_source(source: &CollectionDescription) -> bool {
    series_of(source).is_some()
}

/// Number of adjacent original captures required to answer this source's counter question.
pub fn counter_history_depth(source: &CollectionDescription) -> u32 {
    series_of(source).map_or(0, CounterHistoryFamily::depth)
}

fn history_capture(source: &CollectionDescription) -> Option<HistoryCapture<'_, SnapshotDataset>> {
    Some(HistoryCapture {
        target: &source.target,
        header: source.observation.snapshot()?,
        acquisition: source.observation.snapshot_acquisition_context(),
    })
}

fn history_row<'a>(
    source: &CollectionDescription,
    reference: &'a DiagnosticEvidenceRef,
    record: &'a TelemetryRecord,
) -> Option<HistoryRow<'a>> {
    let row = record.operational()?;
    Some(HistoryRow {
        reference,
        sample: row.observed_sample(),
        counters: if let ObservationBody::CounterSet(counters) = &row.body { Some(counters) } else { None },
        statements: SourceObservation::listed_statements(source, row).unwrap_or_default(),
    })
}

/// What a verified capture adds to its series.
pub(super) fn counter_frame(
    originals: &DiagnosticOriginals<'_, TelemetryRecord>,
    scope: &Arc<DiagnosticScope>,
) -> Result<Option<CounterIncidentFrame>> {
    let super::DiagnosticPopulation::Source { source: DiagnosticSourceKind::Provider(family), .. } = scope.population
    else {
        return Ok(None);
    };
    let Some(series) = CounterHistorySeries::of(family) else { return Ok(None) };
    let source = originals.source();
    let invalid = || CollectionStop::InvalidPage.error();
    let capture = history_capture(source).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let bounds = capture.header.observation_bounds().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let rows: Vec<_> =
        originals.rows().iter().filter_map(|row| history_row(source, row.reference, row.record)).collect();
    let readings = CounterReadings::of(series, &capture, &rows)?;
    Ok(readings.map(|readings| AdjacentCounters::new(scope, bounds, readings)))
}

impl CounterIncidentInterval<'_> {
    pub fn authenticates(
        self,
        earlier: &DiagnosticOriginalEvidence,
        later: &DiagnosticOriginalEvidence,
    ) -> Result<bool> {
        self.authenticates_with_baseline(None, earlier, later)
    }

    pub fn authenticates_with_baseline(
        self,
        baseline: Option<&DiagnosticOriginalEvidence>,
        earlier: &DiagnosticOriginalEvidence,
        later: &DiagnosticOriginalEvidence,
    ) -> Result<bool> {
        if baseline.is_some() != self.evidence().baseline().is_some() {
            return Ok(false);
        }
        if self.series().is_none() {
            let Some((after, before)) = later.replication_frame().zip(earlier.replication_frame()) else {
                return Ok(false);
            };
            return Ok(after.precedes(before)?
                && after
                    .local_counters()
                    .zip(before.local_counters())
                    .is_some_and(|(after, before)| self.lies_between(after, &[before])));
        }
        let before = baseline.into_iter().chain([earlier]).map(DiagnosticOriginalEvidence::counter_frame);
        let Some((after, before)) = later.counter_frame().zip(before.collect::<Option<Vec<_>>>()) else {
            return Ok(false);
        };
        Ok(after.following(before).is_some_and(|before| self.lies_between(after.readings(), &before)))
    }

    pub(in crate::telemetry) fn matches_frame(self, capture: &DiagnosticOriginalEvidence) -> bool {
        let readings = match self.series() {
            Some(_) => capture.counter_frame().map(CounterIncidentFrame::readings),
            None => capture.replication_frame().and_then(|frame| frame.local_counters()),
        };
        readings.is_some_and(|readings| self.ends_in(readings))
    }

    pub(super) fn matches_after(self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        let reference = self.evidence().after;
        let Some(series) = self.series() else {
            let row = DiagnosticOriginalRow { reference, record: row };
            return replication_scope_complete(source)
                && super::replication_trends::member_readings(source, &[row])
                    .is_some_and(|readings| self.ends_in(&readings));
        };
        series_of(source) == Some(series)
            && history_capture(source)
                .zip(history_row(source, reference, row))
                .is_some_and(|(capture, row)| self.confirms(&capture, &row))
    }
}
