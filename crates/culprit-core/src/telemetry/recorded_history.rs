//! Which statements a capture can rank, and how far it read their hour. A query history says both itself. For counters, the
//! engine says whose they are, and the read says since when it counts.
use super::{
    CollectionDescription, DiagnosticPopulation, DiagnosticScope, Observation, ObservationBody, SnapshotDataset,
    TelemetryRecord, diagnostics::qualified_scope,
};
use culprit_checks::ledger::hour_of;
use culprit_model::{
    Result, UtcInstant, derived_diagnosis::CollectedQueryPopulation, error_detail::CollectionStop, ledger::UtcHour,
    locate_error,
};
use culprit_protocol::{
    CollectionTarget, CountedHistory, CountedSource, IntervalRecording, QueryIdGeneration, SourcePartition,
};

/// `None` if this isn't the name of statement counters whose hours can be ranked.
pub(in crate::telemetry) fn counted_source(target: &CollectionTarget, name: &str) -> Option<&'static CountedSource> {
    let source = crate::engines::builtin_analysis_policies().counted_source(&target.engine());
    source.filter(|source| source.name == name)
}

pub(crate) struct RecordedIn {
    pub query_ids: QueryIdGeneration,
    pub recording: IntervalRecording,
}

impl CollectionDescription {
    /// `None` if this isn't a read of statement counters, or if nobody knows which server they are from.
    pub(crate) fn counted_history(&self) -> Option<CountedHistory> {
        if self.observation.snapshot()?.dataset != SnapshotDataset::StatementCounters {
            return None;
        }
        (counted_source(&self.target, &self.source)?.history)(&self.partition).ok()
    }

    /// `None` if this capture has no statements of that history.
    pub(crate) fn recorded_in(&self, history: &CollectedQueryPopulation) -> Option<RecordedIn> {
        if let Some(history) = self.query_history() {
            return Some(RecordedIn { query_ids: history.query_ids.clone(), recording: history.recording });
        }
        let counted = self.counted_history().filter(|counted| counted.population == *history)?;
        // Work that can be missing is marked in the numbers.
        Some(RecordedIn { query_ids: counted.query_ids, recording: IntervalRecording::Throughout })
    }

    /// Since when these statements are counted.
    pub fn recorded_from<'r>(&self, records: impl IntoIterator<Item = &'r TelemetryRecord>) -> Option<UtcInstant> {
        if let Some(history) = self.query_history() {
            return UtcInstant::parse(&history.interval.from).ok();
        }
        self.counted_history()?;
        records.into_iter().find_map(|record| match record {
            TelemetryRecord::Operational(Observation { body: ObservationBody::StatementPopulation(all), .. }) => {
                all.since.as_ref().map(|since| since.observed_at.clone())
            }
            _ => None,
        })
    }

    /// Every hour of one history shares this scope, so an incident can last longer than one of them.
    pub(crate) fn history_scope(&self, history: CollectedQueryPopulation) -> Result<DiagnosticScope> {
        let invalid = || locate_error!(CollectionStop::InvalidPage.error());
        let RecordedIn { query_ids, .. } = self.recorded_in(&history).ok_or_else(invalid)?;
        let DiagnosticScope { target, partition, source, measurement_scope, .. } = qualified_scope(self)?;
        // The history already names the server that counts, and the incident goes on when that server is restarted.
        let partition = if self.query_history().is_some() { partition } else { SourcePartition::Target };
        let native_epoch = query_ids.id().map(str::to_owned);
        let population = DiagnosticPopulation::QueryHistory { history };
        let scope = DiagnosticScope { target, partition, source, population, measurement_scope, native_epoch };
        scope.is_valid().then_some(scope).ok_or_else(invalid)
    }

    /// The scope of this capture for an incident of the given one.
    pub(crate) fn scope_like(&self, scope: &DiagnosticScope) -> Result<DiagnosticScope> {
        match &scope.population {
            DiagnosticPopulation::QueryHistory { history } => self.history_scope(history.clone()),
            DiagnosticPopulation::Activity { .. } | DiagnosticPopulation::Source { .. } => self.diagnostic_scope(),
        }
    }

    /// Whether this capture read an hour exactly up to that time. For counters, only the analysis knows the hour, so this
    /// says whether they can have done so.
    pub(in crate::telemetry) fn read_hour_until(&self, at: &UtcInstant) -> bool {
        if self.query_history().is_some() {
            return self.recorded_until().as_ref() == Some(at);
        }
        let read = self.counted_history().and_then(|_| self.observation.snapshot());
        let Some((from, until)) = read.and_then(|read| {
            Some((UtcInstant::parse(&read.observed_from).ok()?, UtcInstant::parse(&read.observed_until).ok()?))
        }) else {
            return false;
        };
        // An interval can end a few minutes after its hour, and then the hour was read up to its end.
        let ends_hour = UtcHour::containing(&from).start().as_ref() == Some(at);
        *at <= until && (*at >= from || ends_hour)
    }

    /// Whether this capture is about the time after that too.
    pub(in crate::telemetry) fn read_past(&self, at: &UtcInstant) -> bool {
        match self.query_history() {
            Some(_) => self.recorded_until().is_some_and(|until| *at <= until),
            None => {
                let read = self.counted_history().and_then(|_| self.observation.snapshot());
                read.and_then(|read| UtcInstant::parse(&read.observed_until).ok()).is_some_and(|until| *at <= until)
            }
        }
    }

    fn recorded_until(&self) -> Option<UtcInstant> {
        let interval = &self.query_history()?.interval;
        let end = hour_of(interval)?.end()?;
        Some(UtcInstant::parse(&interval.until).ok()?.min(end))
    }
}

#[cfg(test)]
mod tests;
