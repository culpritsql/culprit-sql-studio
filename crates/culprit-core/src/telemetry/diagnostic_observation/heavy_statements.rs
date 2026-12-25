//! The incidents of statements that needed a large part of an hour, far more than they usually do. The analysis of the
//! hour says which ones those are. Here each of them gets its rows, and its incident goes on or ends.
use super::{
    Baseline, CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEpisode,
    DiagnosticObservationUpdate, DiagnosticOriginalRow, DiagnosticRecoveryProof, DiagnosticSignal, OriginalEvidence,
    Result, TelemetryRecord, invalid,
};
use crate::telemetry::{DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticReport, DiagnosticScope};
use culprit_checks::ledger::{AfterHour, Ledger, after_hour, comes_back, opening};
use culprit_model::{
    UtcInstant,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::UtcHour,
    locate_error,
    runtime_measurement::{RuntimeMeasurement, RuntimeMetricKey},
    workload::heavy::{HeavyStatement, RecordedHour},
};
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticOriginals,
    QueryExecutionPopulation, QueryHistoryDescription,
    diagnostic_revision::{Absence, ObservationBatch},
};
use std::collections::{BTreeMap, HashMap};

/// The plans of the queries that took the most time. More of them say nothing new.
const MOST_ROWS: usize = 16;

/// One hour of a query history, with the statements that needed a large part of it.
pub struct HeavyStatementEvidence<'a> {
    scope: DiagnosticScope,
    input: &'a DiagnosticCaptureRef,
    recorded: &'a RecordedHour,
    /// When the hour ended.
    at: UtcInstant,
    /// Of each statement, the row that took the most time first.
    rows: Vec<Vec<DiagnosticEvidenceRef>>,
}

impl<'a> HeavyStatementEvidence<'a> {
    /// The caller has authenticated the capture, and knows that its analysis said this about the hour.
    pub fn new(
        source: &CollectionDescription,
        input: &'a DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'_>],
        recorded: &'a RecordedHour,
    ) -> Result<Self> {
        DiagnosticOriginals::new(source, input, rows)?;
        let hour = source.recorded_hour().filter(|hour| hour.start().as_ref() == Some(&recorded.hour));
        let at = hour.and_then(|hour| UtcHour(hour.0 + 1).start()).ok_or_else(|| locate_error!(invalid()))?;
        let history = source.query_history().ok_or_else(|| locate_error!(invalid()))?;
        let rows = rows_of_each(history, rows, recorded)?;
        if recorded.heavy.iter().any(|statement| !statement.is_valid() || statement.hour != recorded.hour)
            || rows.iter().any(Vec::is_empty)
        {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { scope: source.history_scope(recorded.history.clone())?, input, recorded, at, rows })
    }

    /// `None` if the hour changes no incident. The ledger is the one of this history, and already has the hour.
    pub fn observe(
        &self,
        previous: Option<&DiagnosticCheckpoint>,
        ledger: &Ledger,
        analyzed_at: &str,
    ) -> Result<Option<DiagnosticObservationUpdate>> {
        let mut batch = Baseline::admit(previous, &[], &self.scope, self.input, &self.at, analyzed_at)?;
        // An hour that was read late can't change what is known of the ones after it.
        if batch.ongoing().any(|episode| episode.last_seen_at > self.at) {
            return Ok(None);
        }
        let hour = UtcHour::containing(&self.recorded.hour);
        let mut after = BTreeMap::new();
        for episode in batch.ongoing() {
            let opened = episode.signal.heavy_statement().zip(episode.heavy_since());
            let (opened, since) = opened.ok_or_else(|| locate_error!(invalid()))?;
            let since = UtcHour::containing(since);
            after.insert(episode.id.clone(), after_hour(opened, since, hour, &self.recorded.heavy, ledger));
        }
        let ongoing: Vec<_> = batch.ongoing().filter(|episode| after[&episode.id] == AfterHour::GoesOn).collect();
        for (heavy, rows) in self.recorded.heavy.iter().zip(&self.rows) {
            let record = |episode: &mut DiagnosticEpisode| {
                episode.report = Some(DiagnosticReport::OriginalObservation {
                    observation: rows[0].clone(),
                    peers: rows[1..].to_vec(),
                    verdict: None,
                });
                // The hour already says everything, so there's no question to ask.
                (episode.analysis, episode.issue) = (DiagnosticAnalysisStatus::Recorded, None);
                Ok(())
            };
            if let Some(episode) = ongoing.iter().find(|episode| episode.signal.is_about(heavy)) {
                batch.observe(&episode.signal, &rows[0], |episode, _| record(episode))?;
                continue;
            }
            // The one that is ongoing is about another kind of work, or it can't be recognized any more.
            let Some(opened) =
                opening(heavy, ledger).filter(|opened| !batch.ongoing().any(|episode| episode.signal.is_about(opened)))
            else {
                continue;
            };
            match self.paused(&batch, &opened) {
                Paused::ReadLate => {}
                Paused::ComesBack(episode) => batch.come_back(episode, &self.recorded.hour, &rows[0], record)?,
                Paused::None => {
                    batch.observe(&signal(opened, &rows[0]), &rows[0], |episode, _| record(episode))?;
                }
            }
        }
        batch.review_absences(|episode| {
            if self.scope.replaces(&episode.scope) {
                // An hour from before the restore can be read after it.
                return (episode.last_seen_at <= self.at).then(|| Absence {
                    recovery: Some(DiagnosticRecoveryProof::HistoryReplaced {
                        capture: self.input.clone(),
                        at: self.at.clone(),
                    }),
                    issue: None,
                });
            }
            let recovery = match after.get(&episode.id)? {
                AfterHour::GoesOn | AfterHour::Undecided => return None,
                AfterHour::Lost => None,
                AfterHour::Over { since } => Some(DiagnosticRecoveryProof::QuietHours {
                    capture: self.input.clone(),
                    since: since.start()?,
                    until: self.at.clone(),
                }),
            };
            Some(Absence { recovery, issue: None })
        })?;
        let update = batch.finish()?.with_focuses(Vec::new());
        Ok((!update.revisions.is_empty()).then_some(update))
    }

    /// The incident of this statement that ended a short time ago, if there is one.
    fn paused<'e>(&self, batch: &ObservationBatch<'e, DiagnosticEpisode>, now: &HeavyStatement) -> Paused<'e> {
        let mut last: Option<&DiagnosticEpisode> = None;
        for episode in batch.paused().filter(|episode| episode.signal.is_about(now)) {
            let Some((quiet, opened)) = episode.quiet_hours().zip(episode.signal.heavy_statement()) else { continue };
            if quiet.until > self.recorded.hour {
                return Paused::ReadLate;
            }
            let is_last = last.is_none_or(|other| other.last_seen_at < episode.last_seen_at);
            if is_last && comes_back(opened, UtcHour::containing(&quiet.from), now) {
                last = Some(episode);
            }
        }
        last.map_or(Paused::None, Paused::ComesBack)
    }

    fn statement(&self, episode: &DiagnosticEpisode) -> Option<(&HeavyStatement, &[DiagnosticEvidenceRef])> {
        if episode.scope != self.scope || !episode.is_valid() {
            return None;
        }
        let mut heavy = self.recorded.heavy.iter().zip(&self.rows);
        heavy.find(|(heavy, _)| episode.signal.is_about(heavy)).map(|(heavy, rows)| (heavy, rows.as_slice()))
    }
}

enum Paused<'a> {
    None,
    /// The same work of the same statement.
    ComesBack(&'a DiagnosticEpisode),
    /// This hour was read after the quiet hours that followed it, so it can't change what they say.
    ReadLate,
}

impl OriginalEvidence for HeavyStatementEvidence<'_> {
    fn starts_episode(&self, episode: &DiagnosticEpisode) -> Result<bool> {
        Ok(episode.first_seen_at == self.at
            && self.statement(episode).is_some_and(|(heavy, rows)| {
                rows[0] == episode.first
                    && episode.signal.heavy_statement().is_some_and(|opened| {
                        opened.hour == heavy.hour
                            && opened.queries == heavy.queries
                            && opened.work.iter().all(|work| heavy.work.contains(work))
                    })
            }))
    }

    fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        let Some(DiagnosticReport::OriginalObservation { observation, peers, verdict: None }) = &episode.report else {
            return false;
        };
        observation == &episode.latest
            && self.statement(episode).is_some_and(|(_, rows)| rows[0] == *observation && rows[1..] == **peers)
    }

    fn confirms_recovery(&self, episode: &DiagnosticEpisode, proof: &DiagnosticRecoveryProof) -> bool {
        let (capture, at, is_of_scope) = match proof {
            DiagnosticRecoveryProof::QuietHours { capture, until, .. } => (capture, until, episode.scope == self.scope),
            DiagnosticRecoveryProof::HistoryReplaced { capture, at } => {
                (capture, at, self.scope.replaces(&episode.scope))
            }
            _ => return false,
        };
        capture == self.input && *at == self.at && is_of_scope && episode.accepts_recovery(proof)
    }
}

impl DiagnosticEpisode {
    /// Whether the incident of a statement was last seen in the hour of this capture. Its rows are checked one by one,
    /// and which statement they belong to was known to the analysis of the whole hour.
    pub fn was_seen_in_hour_of(&self, source: &CollectionDescription) -> bool {
        self.signal.heavy_statement().is_some()
            && source.scope_like(&self.scope).is_ok_and(|scope| scope.same_scope(&self.scope))
            && source.recorded_hour().and_then(|hour| UtcHour(hour.0 + 1).start()).as_ref() == Some(&self.last_seen_at)
    }
}

/// Whether the hour can change an incident at all. Most hours don't, and then nobody has to read the capture again.
pub fn can_change_incidents(previous: Option<&DiagnosticCheckpoint>, recorded: &RecordedHour, ledger: &Ledger) -> bool {
    let mut open = previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes);
    let is_of_history = |episode: &DiagnosticEpisode| {
        episode.lifecycle != DiagnosticLifecycle::Resolved
            && matches!(&episode.scope.population, DiagnosticPopulation::QueryHistory { history } if *history == recorded.history)
    };
    open.any(is_of_history) || recorded.heavy.iter().any(|heavy| opening(heavy, ledger).is_some())
}

fn signal(opened: HeavyStatement, first: &DiagnosticEvidenceRef) -> DiagnosticSignal {
    DiagnosticSignal::OriginalObservation {
        condition: DiagnosticOriginalCondition::HeavyStatement { opened: Box::new(opened) },
        native_key: first.native_key.clone(),
    }
}

/// The rows of this history, for each statement of the hour.
fn rows_of_each(
    history: &QueryHistoryDescription,
    rows: &[DiagnosticOriginalRow<'_>],
    recorded: &RecordedHour,
) -> Result<Vec<Vec<DiagnosticEvidenceRef>>> {
    let mut statements = HashMap::<&str, Vec<_>>::new();
    for (index, heavy) in recorded.heavy.iter().enumerate() {
        for query in &heavy.queries {
            statements.entry(&query.query_id).or_default().push((index, &query.qualifiers));
        }
    }
    let mut found = vec![Vec::new(); recorded.heavy.len()];
    for row in rows {
        let TelemetryRecord::QueryRuntime(runtime) = row.record else { continue };
        let Some(query) = runtime.key.references.query.as_ref().map(|query| &query.native) else { continue };
        let Some(named) = statements.get(query.id.as_str()) else { continue };
        let is_of_history = match history.population_binding.resolve(&runtime.key.native.qualifiers)? {
            QueryExecutionPopulation::Unknown => false,
            QueryExecutionPopulation::Unpartitioned => recorded.history == CollectedQueryPopulation::Unpartitioned,
            QueryExecutionPopulation::Population(of) => {
                matches!(&recorded.history, CollectedQueryPopulation::Population { identity } if identity == of)
            }
        };
        if is_of_history {
            for (index, _) in named.iter().filter(|(_, qualifiers)| **qualifiers == query.qualifiers) {
                found[*index].push((time(runtime), row.reference));
            }
        }
    }
    Ok(found.into_iter().map(costliest).collect())
}

fn costliest(mut rows: Vec<(f64, &DiagnosticEvidenceRef)>) -> Vec<DiagnosticEvidenceRef> {
    // Rows that arrive in another order have to give the same incident.
    let place = |row: &DiagnosticEvidenceRef| (row.batch_id.clone(), row.row_ordinal);
    rows.sort_by(|(one, first), (other, second)| other.total_cmp(one).then_with(|| place(first).cmp(&place(second))));
    rows.into_iter().take(MOST_ROWS).map(|(_, row)| row.clone()).collect()
}

fn time<Pages>(row: &RuntimeMeasurement<Pages>) -> f64 {
    let average = row.metric(&RuntimeMetricKey::Duration).and_then(|duration| duration.average);
    average.unwrap_or(0.0) * row.executions.get() as f64
}

#[cfg(test)]
mod tests;
