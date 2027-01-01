//! Adjacent scheduled captures support exact native counter intervals. Each engine owns the meaning of its counters.
use super::{
    CollectionDescription, DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticOriginalEvidence,
    DiagnosticOriginalRow, DiagnosticScope, DiagnosticSignal, DiagnosticSourceKind, EngineIncident, ProviderIncident,
    ProviderIncidentSource, Result, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, TelemetryRecord,
    diagnostic_original_source_kind,
};
use crate::ObservationBody;
use culprit_check_kit::incident_limit::LimitedIncident;
use culprit_model::error_detail::CollectionStop;
pub use culprit_protocol::counter_history::counter_history_predecessors;
use culprit_protocol::{
    DiagnosticEvidenceRef, DiagnosticOriginals, StateSnapshotDescription, capture_digest,
    counter_history::{
        AdjacentCounterReadings, AdjacentCounters, CounterEvidence, CounterHistoryCapture, CounterHistoryFamily,
    },
    diagnostic_revision::{Comparison, CountedAround, RevisionSignal},
    own_histories::{ChangedMostRows, HistoryCapture, HistoryRow},
    replication_pressure::{ReplicationMemberSource, replication_scope_complete},
};
use std::sync::Arc;

culprit_knowledge_roster::engine_histories! {
    ProviderIncidentSource find EngineIncident;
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

/// Whether the captures of this series list statements, so that a later one can name who did the most of something.
pub fn counts_statements(source: &CollectionDescription) -> bool {
    let dataset = source.observation.snapshot().map(|snapshot| snapshot.dataset);
    counter_history_source(source) && dataset == Some(SnapshotDataset::StatementCounters)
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
        let before = baseline.into_iter().chain([earlier]);
        if self.series().is_none() {
            let read = Self::members(&before.collect::<Vec<_>>(), later)?;
            return Ok(read.is_some_and(|(before, after)| self.lies_between(after, &before)));
        }
        let before = before.map(DiagnosticOriginalEvidence::counter_frame);
        let Some((after, before)) = later.counter_frame().zip(before.collect::<Option<Vec<_>>>()) else {
            return Ok(false);
        };
        Ok(after.following(&before).is_some_and(|before| self.lies_between(after.readings(), &before)))
    }

    /// What captures that follow each other say about the members of a replication group. `before` has the oldest first.
    fn members<'c>(
        before: &[&'c DiagnosticOriginalEvidence],
        later: &'c DiagnosticOriginalEvidence,
    ) -> Result<Option<(Vec<&'c CounterReadings>, &'c CounterReadings)>> {
        let frames = before.iter().map(|one| one.replication_frame()).collect::<Option<Vec<_>>>();
        let Some((after, before)) = later.replication_frame().zip(frames) else { return Ok(None) };
        if !after.directly_follows(&before)? {
            return Ok(None);
        }
        let before = before.into_iter().map(|frame| frame.member_readings()).collect::<Option<Vec<_>>>();
        Ok(before.zip(after.member_readings()))
    }

    /// The readings of two captures that follow each other, the earlier ones first. `None` if they can't be compared.
    pub(in crate::telemetry) fn neighbours<'c>(
        self,
        earlier: &'c DiagnosticOriginalEvidence,
        later: &'c DiagnosticOriginalEvidence,
    ) -> Result<Option<[&'c CounterReadings; 2]>> {
        if self.series().is_none() {
            return Ok(Self::members(&[earlier], later)?.map(|(before, after)| [before[0], after]));
        }
        let Some((after, before)) = later.counter_frame().zip(earlier.counter_frame()) else { return Ok(None) };
        Ok(after.directly_before([before]).map(|before| [before, after.readings()]))
    }

    /// Whether this capture can have a row of these counters.
    pub(super) fn is_counted_in(self, source: &CollectionDescription) -> bool {
        match self.series() {
            Some(series) => series_of(source) == Some(series),
            None => replication_scope_complete(source),
        }
    }

    pub(super) fn matches_after(self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        let reference = self.evidence().after;
        let Some(series) = self.series() else {
            let row = [DiagnosticOriginalRow { reference, record: row }];
            return replication_scope_complete(source)
                && source.member_readings(&row).is_some_and(|readings| self.ends_in(&readings));
        };
        series_of(source) == Some(series)
            && history_capture(source)
                .zip(history_row(source, reference, row))
                .is_some_and(|(capture, row)| self.confirms(&capture, &row))
    }
}

impl DiagnosticEpisode {
    /// Who changed the most rows when it happened, if it comes from changed rows and these reads of the statement counters
    /// enclose that time.
    pub fn changed_most_rows<'a>(
        &self,
        now: &'a CounterIncidentFrame,
        before: impl IntoIterator<Item = &'a CounterIncidentFrame>,
    ) -> Option<ChangedMostRows<'a>> {
        let DiagnosticSignal::OriginalObservation {
            condition: DiagnosticOriginalCondition::Provider { incident: ProviderIncident::Engine(incident) },
            ..
        } = &self.signal
        else {
            return None;
        };
        let before = now.readings_before(before).filter(|_| now.is_of(&self.scope.target))?;
        now.readings().changed_most_rows(incident, &before)
    }

    /// The two reads that say it. `None` if two others did that already.
    pub fn counted_by<'a>(
        &self,
        now: &'a CounterIncidentFrame,
        before: impl IntoIterator<Item = &'a CounterIncidentFrame>,
    ) -> Option<CountedAround> {
        let found = self.changed_most_rows(now, before).filter(|_| self.counted_around.is_none())?;
        Some(CountedAround { before: found.before.capture_ref(), after: found.after.capture_ref() })
    }
}

/// What two reads that follow each other say about an incident of a counter.
pub(super) struct Compared {
    pub rows: Comparison,
    pub is_over: bool,
}

/// A busy server counts some of these all the time. Below its limit that is no trouble, and no further time of one either.
pub(super) fn is_everyday(change: &ProviderIncident) -> bool {
    change.native().recovery_policy().is_moment() && !change.opens_an_incident()
}

pub(super) fn both_rows(evidence: CounterEvidence<'_>) -> Comparison {
    Comparison { observation: evidence.after.clone(), compared_with: evidence.before.clone() }
}

impl DiagnosticSignal {
    /// Whether this change of counters belongs to the incident.
    pub(super) fn is_about_change(&self, change: &ProviderIncident) -> bool {
        let Self::OriginalObservation { condition, .. } = self else { return false };
        condition.is_same_trouble(&DiagnosticOriginalCondition::Provider { incident: change.clone() })
    }

    /// `None` if they can't tell. A moment is there again if the same counter has grown once more.
    pub(super) fn compared(&self, before: &CounterReadings, now: &CounterReadings) -> Option<Compared> {
        if !self.is_moment() {
            let next = self.counter_interval()?.follow_up(now, before)?;
            return Some(Compared { rows: both_rows(next.evidence), is_over: next.is_over });
        }
        let shown = |change: &ProviderIncident| self.is_about_change(change) && !is_everyday(change);
        let again = now.changes_after(&[before]).into_iter().map(ProviderIncident::Engine).find(shown)?;
        let evidence = again.counter_interval()?.evidence();
        Some(Compared { rows: both_rows(evidence), is_over: false })
    }
}

#[cfg(test)]
mod tests;
