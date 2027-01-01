//! Which statements a capture can rank, and how far it read their hour. A query history says both itself. For counters, the
//! engine says whose they are, and the read says since when it counts. For a report with the end of a log, the engine says
//! which parts of the hour it has.
//!
//! This is also the only place that says whether a capture belongs to an incident of such hours.
use super::{
    CollectionDescription, DiagnosticEpisode, DiagnosticPopulation, DiagnosticRecoveryProof, DiagnosticScope,
    Observation, ObservationBody, SnapshotDataset, TelemetryRecord, diagnostics::qualified_scope,
};
use culprit_checks::ledger::hour_of;
use culprit_model::{
    Result, TelemetryInterval, UtcInstant, derived_diagnosis::CollectedQueryPopulation, error_detail::CollectionStop,
    ledger::UtcHour, locate_error,
};
use culprit_protocol::{
    CollectionTarget, CountedHistory, CountedNumbers, CountedSource, DiagnosticAncestryReference,
    DiagnosticAncestryRole, DiagnosticEvidenceRef, IntervalRecording, QueryIdGeneration, SourcePartition,
    diagnostic_revision::RevisionEpisode,
};

/// `None` if this isn't the name of a read whose statements can be ranked by the hour.
pub(in crate::telemetry) fn counted_source(target: &CollectionTarget, name: &str) -> Option<&'static CountedSource> {
    let source = crate::engines::builtin_analysis_policies().counted_source(&target.engine());
    source.filter(|source| source.name == name)
}

pub(crate) struct RecordedIn {
    /// The ledger keeps the hours under this name.
    pub source: String,
    pub query_ids: QueryIdGeneration,
    pub recording: IntervalRecording,
}

/// What a capture says itself about whose hours it read. The scope ID of a capture names one run of the server, and an
/// incident of counted hours outlives that run. So an ID never proves that a capture belongs to such an incident, and only
/// the description of the capture makes one of these.
pub(in crate::telemetry) struct CapturedHistory<'a> {
    source: &'a CollectionDescription,
    scope: DiagnosticScope,
}

impl<'a> CapturedHistory<'a> {
    pub fn new(source: &'a CollectionDescription, history: CollectedQueryPopulation) -> Result<Self> {
        Ok(Self { source, scope: source.history_scope(history)? })
    }

    /// The same history as the one that this scope is about. It can still be the one of another server.
    fn like(source: &'a CollectionDescription, scope: &DiagnosticScope) -> Option<Self> {
        Self::new(source, scope.population.history()?.clone()).ok()
    }

    /// The scope of an incident that this capture opens.
    pub fn scope(&self) -> &DiagnosticScope {
        &self.scope
    }

    /// Whether an incident with this scope can open or go on in this capture.
    pub fn shows(&self, scope: &DiagnosticScope) -> bool {
        self.scope.same_scope(scope)
    }

    /// Whether this capture can end an incident with this scope for that reason.
    pub fn ends(&self, scope: &DiagnosticScope, proof: &DiagnosticRecoveryProof) -> bool {
        match proof {
            DiagnosticRecoveryProof::QuietHours { until, .. } => self.shows(scope) && self.read_past(until),
            DiagnosticRecoveryProof::HistoryReplaced { at, .. } => self.scope.replaces(scope) && self.read_until(at),
            _ => false,
        }
    }

    /// Whether this capture read an hour exactly up to that time. For counters, only the analysis knows the hour, so this
    /// says whether they can have done so.
    pub fn read_until(&self, at: &UtcInstant) -> bool {
        if self.source.query_history().is_some() {
            return self.source.recorded_until().as_ref() == Some(at);
        }
        if let Some((_, parts)) = self.source.logged_parts() {
            return parts.iter().any(|part| UtcInstant::parse(&part.until).is_ok_and(|until| until == *at));
        }
        let read = self.source.observation.snapshot();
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
    fn read_past(&self, at: &UtcInstant) -> bool {
        let read = match (self.source.query_history(), self.source.logged_parts()) {
            (Some(_), _) => self.source.recorded_until(),
            (None, Some((_, parts))) => parts.last().and_then(|part| UtcInstant::parse(&part.until).ok()),
            (None, None) => {
                let read = self.source.observation.snapshot();
                read.and_then(|read| UtcInstant::parse(&read.observed_until).ok())
            }
        };
        read.is_some_and(|until| *at <= until)
    }
}

impl DiagnosticEpisode {
    /// Whether this capture can be what the incident refers to in this role. The queue, the archive and the analysis ask it
    /// for each reference that they open. Only the incidents of hours need it: for all others, the scope ID of the capture
    /// already says that it's from the same run of the same server.
    pub fn accepts_link(&self, link: &DiagnosticAncestryReference<'_>, source: &CollectionDescription) -> bool {
        use DiagnosticAncestryRole as Role;
        if self.scope.population.history().is_none() {
            return true;
        }
        let shows = |at: Option<&UtcInstant>| {
            CapturedHistory::like(source, &self.scope)
                .is_some_and(|own| own.shows(&self.scope) && at.is_none_or(|at| own.read_until(at)))
        };
        match link.role {
            Role::FirstObservation => shows(Some(&self.first_seen_at)),
            Role::LatestObservation => shows(Some(&self.last_seen_at)),
            Role::PeakObservation => shows(None),
            Role::ReportedEvidence if link.record().is_some_and(|row| self.is_text(row)) => {
                source.has_texts_of(&self.scope)
            }
            Role::ReportedEvidence => shows(Some(&self.last_seen_at)),
            Role::Recovery => self
                .recovery
                .as_ref()
                .is_some_and(|proof| self.matches_recovery_header(proof, source, proof.capture(), None)),
            // These belong to a question about the incident, to its answer or to an analysis. Each of them has its own check.
            Role::Input
            | Role::SignalEvidence
            | Role::AnswerEvidence
            | Role::SourceBasis
            | Role::SourceResult
            | Role::Investigation
            | Role::SharedExecutionOwner
            | Role::AnalysisObservation
            | Role::AnalysisCatalog
            | Role::AnalysisRevision
            | Role::AnalysisRelatedEvidence => true,
        }
    }

    /// Whether the incident of a statement was last seen in this capture. Its rows are checked one by one, and which
    /// statement they belong to was known to the analysis of the whole capture.
    pub fn was_last_seen_in(&self, source: &CollectionDescription) -> bool {
        CapturedHistory::like(source, &self.scope)
            .is_some_and(|own| own.shows(&self.scope) && own.read_until(&self.last_seen_at))
    }

    /// Whether this capture can end an incident of hours for that reason.
    pub(in crate::telemetry) fn can_end_in(
        &self,
        source: &CollectionDescription,
        proof: &DiagnosticRecoveryProof,
    ) -> bool {
        CapturedHistory::like(source, &self.scope).is_some_and(|own| own.ends(&self.scope, proof))
    }

    fn is_text(&self, row: &DiagnosticEvidenceRef) -> bool {
        self.report.as_ref().is_some_and(|report| report.definitions().contains(row))
    }
}

impl CollectionDescription {
    /// `None` if this read doesn't have what every statement did, or if nobody knows which server it is from.
    pub(crate) fn counted_history(&self) -> Option<CountedHistory> {
        (self.counted_source()?.history)(&self.partition).ok()
    }

    fn counted_source(&self) -> Option<&'static CountedSource> {
        let dataset = self.observation.snapshot()?.dataset;
        let counted = counted_source(&self.target, &self.source)?;
        let has_every_statement = match counted.numbers {
            // The read of their texts can have the same name.
            CountedNumbers::SinceReadBefore => dataset == SnapshotDataset::StatementCounters,
            // So can the answer to a question about one of its rows.
            CountedNumbers::InParts(_) => dataset == SnapshotDataset::Operational && self.own_scope().is_none(),
        };
        has_every_statement.then_some(counted)
    }

    /// The name of the log that a report has the end of, and the full parts of an hour that it has from there. `None` for
    /// every other read.
    pub fn logged_parts(&self) -> Option<(&'static str, Vec<TelemetryInterval>)> {
        let CountedNumbers::InParts(logged) = self.counted_source()?.numbers else { return None };
        let report = self.observation.snapshot()?;
        let from = UtcInstant::parse(&report.observed_from).ok()?;
        let read = report.sources.iter().find(|read| read.source == logged.log)?;
        Some((logged.log, (logged.of_read)(&from, read)))
    }

    /// Whether the texts in this capture are those of the server whose hours an incident with this scope is about. A server
    /// that counts its hours itself can have its texts in another read.
    fn has_texts_of(&self, scope: &DiagnosticScope) -> bool {
        match &scope.population {
            DiagnosticPopulation::CountedHistory { history } => {
                let counted = crate::engines::builtin_analysis_policies().counted_source(&self.target.engine());
                let own = counted.and_then(|counted| (counted.history)(&self.partition).ok());
                own.is_some_and(|own| own.population == *history && own.query_ids.id() == scope.native_epoch.as_deref())
            }
            _ => CapturedHistory::like(self, scope).is_some_and(|own| own.shows(scope)),
        }
    }

    /// `None` if this capture has no statements of that history.
    pub(crate) fn recorded_in(&self, history: &CollectedQueryPopulation) -> Option<RecordedIn> {
        if let Some(history) = self.query_history() {
            let (query_ids, recording) = (history.query_ids.clone(), history.recording);
            return Some(RecordedIn { source: self.source.clone(), query_ids, recording });
        }
        let counted = self.counted_history().filter(|counted| counted.population == *history)?;
        let source = match self.counted_source()?.numbers {
            CountedNumbers::SinceReadBefore => &self.source,
            CountedNumbers::InParts(logged) => logged.log,
        };
        // Work that can be missing is marked in the numbers.
        let recording = IntervalRecording::Throughout;
        Some(RecordedIn { source: source.into(), query_ids: counted.query_ids, recording })
    }

    /// Since when these statements are counted.
    pub fn recorded_from<'r>(&self, records: impl IntoIterator<Item = &'r TelemetryRecord>) -> Option<UtcInstant> {
        if let Some(history) = self.query_history() {
            return UtcInstant::parse(&history.interval.from).ok();
        }
        self.counted_history()?;
        if let Some((_, parts)) = self.logged_parts() {
            return UtcInstant::parse(&parts.first()?.from).ok();
        }
        records.into_iter().find_map(|record| match record {
            TelemetryRecord::Operational(Observation { body: ObservationBody::StatementPopulation(all), .. }) => {
                all.since.as_ref().map(|since| since.observed_at.clone())
            }
            _ => None,
        })
    }

    /// Every hour of one history shares this scope, so an incident can last longer than one of them.
    fn history_scope(&self, history: CollectedQueryPopulation) -> Result<DiagnosticScope> {
        let invalid = || locate_error!(CollectionStop::InvalidPage.error());
        let RecordedIn { query_ids, .. } = self.recorded_in(&history).ok_or_else(invalid)?;
        let DiagnosticScope { target, partition, source, measurement_scope, .. } = qualified_scope(self)?;
        let (partition, population) = if self.query_history().is_some() {
            (partition, DiagnosticPopulation::QueryHistory { history })
        } else {
            // The history already names the server that counts, and the incident goes on when that server is restarted.
            (SourcePartition::Target, DiagnosticPopulation::CountedHistory { history })
        };
        let native_epoch = query_ids.id().map(str::to_owned);
        let scope = DiagnosticScope {
            target,
            partition,
            source,
            population,
            measurement_scope,
            native_epoch,
            only_writer: false,
            hidden_start: None,
        };
        scope.is_valid().then_some(scope).ok_or_else(invalid)
    }

    /// The scope of this capture for an incident of the given one.
    fn scope_like(&self, scope: &DiagnosticScope) -> Result<DiagnosticScope> {
        match scope.population.history() {
            Some(history) => self.history_scope(history.clone()),
            None => self.diagnostic_scope(),
        }
    }

    /// Whether this incident can have been seen in this capture.
    pub(crate) fn can_show(&self, episode: &DiagnosticEpisode) -> bool {
        self.scope_like(&episode.scope).is_ok_and(|own| episode.history().is_known_in(&own))
    }

    /// Whether an incident that this capture opened got exactly this scope.
    pub(in crate::telemetry) fn gave_scope(&self, scope: &DiagnosticScope) -> Result<bool> {
        Ok(self.scope_like(scope)? == *scope)
    }

    fn recorded_until(&self) -> Option<UtcInstant> {
        let interval = &self.query_history()?.interval;
        let end = hour_of(interval)?.end()?;
        Some(UtcInstant::parse(&interval.until).ok()?.min(end))
    }
}

#[cfg(test)]
mod tests;
