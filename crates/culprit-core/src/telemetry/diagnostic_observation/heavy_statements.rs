//! The incidents of statements that needed a large part of an hour, far more than they usually do. The analysis of the
//! hour says which ones those are. Here each of them gets its rows, and its incident goes on or ends.
use super::{
    Baseline, CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEpisode,
    DiagnosticObservationUpdate, DiagnosticOriginalRow, DiagnosticRecoveryProof, DiagnosticSignal, OriginalEvidence,
    Result, TelemetryRecord, invalid,
};
use crate::telemetry::{
    DiagnosticOriginalCondition, DiagnosticReport, diagnostics::logged_statement, recorded_history::CapturedHistory,
};
use culprit_check_kit::own_conditions::LoggedStatement;
use culprit_checks::following::is_unseen_for_long;
use culprit_checks::ledger::{
    AfterHour, Ledger, OpenIncident, after_hour, comes_back, is_known_beside, opening, whole_hour,
};
use culprit_checks::work_share::incident::{self, HourIncident, ShownBy};
use culprit_evidence::original_projection::statements::StatementRecord;
use culprit_model::{
    NativeQueryIdentity,
    derived_diagnosis::{CollectedQueryPopulation, runtime::MeasurementRules},
    ledger::UtcHour,
    locate_error,
    runtime_measurement::{RuntimeMeasurement, RuntimeMetricKey},
    statement_metrics::RunEnd,
    workload::heavy::{HeavyStatement, HeavyWork},
};
use culprit_protocol::{
    CountedStatements, DiagnosticAnalysisStatus, DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticOriginals,
    QueryExecutionPopulation, QueryHistoryDescription, RecordedHour, RecordedText, StatementCounterSample,
    StatementObservation, StatementPoint,
    diagnostic_revision::{Absence, Miss, ObservationBatch, ReadLacks},
};
use std::collections::{BTreeMap, HashMap};

/// The plans of the queries that took the most time. More of them say nothing new.
const MOST_ROWS: usize = 16;

/// One hour of a query history, or a part of it, with the statements that needed a large part of it.
pub struct HeavyStatementEvidence<'a> {
    history: CapturedHistory<'a>,
    input: &'a DiagnosticCaptureRef,
    recorded: &'a RecordedHour,
    rows: Vec<StatementRows>,
}

/// The rows of one statement.
struct StatementRows {
    /// The one that took the most time comes first. Of a statement that fails, only the runs that failed.
    measured: Vec<DiagnosticEvidenceRef>,
    /// The rows with its text, if this capture doesn't have it.
    definitions: Vec<DiagnosticEvidenceRef>,
}

impl<'a> HeavyStatementEvidence<'a> {
    /// The caller has authenticated the capture, and knows that its analysis said this about the hour.
    pub fn new(
        source: &'a CollectionDescription,
        input: &'a DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'_>],
        recorded: &'a RecordedHour,
    ) -> Result<Self> {
        DiagnosticOriginals::new(source, input, rows)?;
        let rows = rows_of_each(source, rows, recorded)?;
        let history = CapturedHistory::new(source, recorded.history.clone())?;
        if !recorded.is_valid()
            || !recorded.heavy.iter().all(incident::is_valid)
            || !history.read_until(&recorded.until)
            || rows.iter().any(|rows| rows.measured.is_empty())
        {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { history, input, recorded, rows })
    }

    /// `None` if the hour changes no incident and none is refused. The ledger is the one of this history, and already has the
    /// hour.
    pub fn observe(
        &self,
        previous: Option<&DiagnosticCheckpoint>,
        ledger: &Ledger,
        analyzed_at: &str,
    ) -> Result<Option<DiagnosticObservationUpdate>> {
        let mut batch =
            Baseline::admit(previous, &[], self.history.scope(), self.input, &self.recorded.until, analyzed_at)?;
        // An hour that was read late can't change what is known of the ones after it.
        if batch.ongoing().any(|episode| episode.last_seen_at > self.recorded.until) {
            return Ok(None);
        }
        let mut after = BTreeMap::new();
        for episode in batch.ongoing() {
            let opened = episode.signal.heavy_statement().zip(episode.heavy_since());
            let (opened, since) = opened.ok_or_else(|| locate_error!(invalid()))?;
            let incident = OpenIncident { opened, since, last_seen_at: &episode.last_seen_at };
            after.insert(episode.id.clone(), after_hour(incident, self.recorded, ledger));
        }
        let (ongoing, others): (Vec<_>, Vec<_>) =
            batch.ongoing().partition(|episode| after[&episode.id] == AfterHour::GoesOn);
        for (heavy, rows) in self.recorded.heavy.iter().zip(&self.rows) {
            let costliest = &rows.measured[0];
            let record = |episode: &mut DiagnosticEpisode| {
                self.finish(episode);
                episode.report = Some(DiagnosticReport::OriginalObservation {
                    observation: rows.measured[0].clone(),
                    peers: rows.measured[1..].to_vec(),
                    left_out: 0,
                    definitions: rows.definitions.clone(),
                    compared_with: None,
                    verdict: None,
                });
                // The hour already says everything about its time. What is asked about failures is planned for itself.
                (episode.analysis, episode.issue) = (DiagnosticAnalysisStatus::Recorded, None);
                Ok(())
            };
            if let Some(episode) = ongoing.iter().find(|episode| episode.signal.is_about(heavy)) {
                batch.observe(&episode.signal, costliest, |episode, _| record(episode))?;
                continue;
            }
            // The one that is ongoing is about another kind of work, or it can't be recognized any more.
            let Some(opened) =
                opening(heavy, ledger).filter(|opened| !batch.ongoing().any(|episode| episode.signal.is_about(opened)))
            else {
                continue;
            };
            if is_known_beside(&opened, batch.ongoing_beside().filter_map(|episode| episode.signal.heavy_statement())) {
                continue;
            }
            match self.paused(&batch, &opened) {
                Paused::ReadLate => {}
                Paused::ComesBack(episode) => batch.come_back(episode, &self.recorded.hour, costliest, record)?,
                Paused::None => {
                    batch.observe(&signal(opened, costliest), costliest, |episode, _| record(episode))?;
                }
            }
        }
        for episode in others.into_iter().filter(|episode| !self.whole_hour(episode).is_empty()) {
            batch.amend(episode, |episode| self.finish(episode));
        }
        batch.review_absences(is_unseen_for_long, |episode| {
            if self.history.scope().replaces(&episode.scope) {
                // An hour from before the restore can be read after it.
                return (episode.last_seen_at <= self.recorded.until).then(|| Absence {
                    miss: Miss::Over(DiagnosticRecoveryProof::HistoryReplaced {
                        capture: self.input.clone(),
                        at: self.recorded.until.clone(),
                    }),
                    issue: None,
                });
            }
            let miss = match after.get(&episode.id)? {
                AfterHour::GoesOn | AfterHour::Known | AfterHour::Undecided => return None,
                AfterHour::Inconclusive if episode.lifecycle == DiagnosticLifecycle::Active => Miss::Open,
                AfterHour::Inconclusive => return None,
                AfterHour::Lost => Miss::Unseen(ReadLacks::Row),
                AfterHour::Over { quiet } => Miss::Over(DiagnosticRecoveryProof::QuietHours {
                    capture: self.input.clone(),
                    since: quiet.start.start()?,
                    until: quiet.end.start()?,
                }),
            };
            Some(Absence { miss, issue: None })
        });
        let update = batch.finish()?.with_focuses(Vec::new());
        Ok((!update.revisions.is_empty() || !update.refusals.is_empty()).then_some(update))
    }

    /// What the hour that opened this incident was in the end, if this capture is the end of it.
    fn whole_hour(&self, episode: &DiagnosticEpisode) -> Vec<HeavyWork> {
        episode.signal.heavy_statement().map(|opened| whole_hour(opened, self.recorded)).unwrap_or_default()
    }

    fn finish(&self, episode: &mut DiagnosticEpisode) {
        let whole = self.whole_hour(episode);
        if !whole.is_empty() {
            episode.whole_hour = whole;
        }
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

    fn statement(&self, episode: &DiagnosticEpisode) -> Option<(&HeavyStatement, &StatementRows)> {
        if !self.history.shows(&episode.scope) || !episode.is_valid() {
            return None;
        }
        let mut heavy = self.recorded.heavy.iter().zip(&self.rows);
        heavy.find(|(heavy, _)| episode.signal.is_about(heavy))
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
        Ok(episode.first_seen_at == self.recorded.until
            && self.statement(episode).is_some_and(|(heavy, rows)| {
                rows.measured[0] == episode.first
                    && episode.signal.heavy_statement().is_some_and(|opened| {
                        opened.hour == heavy.hour
                            && opened.so_far == heavy.so_far
                            && opened.queries == heavy.queries
                            && opened.work.iter().all(|work| heavy.work.contains(work))
                    })
            }))
    }

    fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        let Some(DiagnosticReport::OriginalObservation {
            observation,
            peers,
            left_out: 0,
            definitions,
            compared_with: None,
            verdict: None,
        }) = &episode.report
        else {
            return false;
        };
        observation == &episode.latest
            && self.statement(episode).is_some_and(|(_, rows)| {
                rows.measured[0] == *observation && rows.measured[1..] == **peers && rows.definitions == *definitions
            })
    }

    fn confirms_recovery(&self, episode: &DiagnosticEpisode, proof: &DiagnosticRecoveryProof) -> bool {
        let is_of_hour = match proof {
            DiagnosticRecoveryProof::QuietHours { until, .. } => *until <= self.recorded.until,
            DiagnosticRecoveryProof::HistoryReplaced { at, .. } => *at == self.recorded.until,
            _ => false,
        };
        is_of_hour
            && proof.capture() == self.input
            && self.history.ends(&episode.scope, proof)
            && episode.accepts_recovery(proof)
    }

    fn confirms_whole_hour(&self, episode: &DiagnosticEpisode) -> bool {
        self.history.shows(&episode.scope) && self.whole_hour(episode) == episode.whole_hour
    }
}

impl CollectionDescription {
    fn measurement_rules(&self) -> MeasurementRules {
        let profile = culprit_portable_roster::profile_for_id(&self.target.engine());
        profile.map(MeasurementRules::of).unwrap_or_default()
    }

    /// Whether this row of a query history counts failed runs. The incident about them can still ask a question that
    /// begins with such a row.
    pub(in crate::telemetry) fn counts_failed_runs(&self, row: &TelemetryRecord) -> bool {
        matches!(row, TelemetryRecord::QueryRuntime(runtime) if counts_failures(self.measurement_rules(), runtime))
    }

    /// Whether this row of the capture has the text of one of the measured statements.
    pub(crate) fn defines<'r>(
        &self,
        record: &TelemetryRecord,
        measured: impl IntoIterator<Item = &'r TelemetryRecord>,
    ) -> Result<bool> {
        let Some(definition) = record.statement_definition() else { return Ok(false) };
        let is_known =
            measured.into_iter().flat_map(counted).any(|point| point.sample().identity == definition.identity);
        Ok(is_known && definition.matches_source(self)?)
    }
}

fn counts_failures<Pages>(rules: MeasurementRules, runtime: &RuntimeMeasurement<Pages>) -> bool {
    rules.run_end(&runtime.key.native) == Some(RunEnd::Failed)
}

/// One record can have the counters of many statements.
fn counted(record: &TelemetryRecord) -> Vec<StatementPoint<'_>> {
    match record.operational().and_then(StatementObservation::counted_statements) {
        Some(CountedStatements::Listed(points)) => points,
        Some(CountedStatements::All(_) | CountedStatements::Shown(_)) | None => Vec::new(),
    }
}

/// Whether the hour can change an incident at all. Most hours don't, and then nobody has to read the capture again.
pub fn can_change_incidents(previous: Option<&DiagnosticCheckpoint>, recorded: &RecordedHour, ledger: &Ledger) -> bool {
    let mut open = previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes);
    let is_of_history = |episode: &DiagnosticEpisode| {
        !episode.lifecycle.has_ended() && episode.scope.population.history() == Some(&recorded.history)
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
fn rows_of_each<'a>(
    source: &CollectionDescription,
    rows: &'a [DiagnosticOriginalRow<'a>],
    recorded: &RecordedHour,
) -> Result<Vec<StatementRows>> {
    let (history, rules) = (source.query_history(), source.measurement_rules());
    let engine = source.target.engine();
    let mut statements = HashMap::<&str, Vec<_>>::new();
    for (index, heavy) in recorded.heavy.iter().enumerate() {
        for (place, query) in heavy.queries.iter().enumerate() {
            statements.entry(&query.query_id).or_default().push((index, place, &query.qualifiers));
        }
    }
    let mut found = Vec::new();
    found.resize_with(recorded.heavy.len(), Vec::new);
    let mut add = |query: &str, own: &BTreeMap<String, String>, row: MeasuredRow<'a>| {
        let named = statements.get(query).into_iter().flatten().filter(|(_, _, qualifiers)| *qualifiers == own);
        for (index, place, _) in named {
            let row = match (HourIncident::of(&recorded.heavy[*index]).shown_by, row.failed) {
                (ShownBy::EveryRun, _) => row,
                // The query that failed most often comes first, because the question is about its first row.
                (ShownBy::FailedRuns, Some(runs)) => MeasuredRow { place: *place, amount: runs, ..row },
                (ShownBy::FailedRuns, None) => continue,
            };
            found[*index].push(row);
        }
    };
    for row in rows {
        match (row.record, history) {
            (TelemetryRecord::QueryRuntime(runtime), Some(history)) if is_of(history, runtime, recorded)? => {
                if let Some(query) = &runtime.key.references.query {
                    let failed = counts_failures(rules, runtime).then(|| runtime.executions.get() as f64);
                    let (row, amount) = (row.reference, time(runtime));
                    let measured = MeasuredRow { place: 0, amount, failed, row, counted: None };
                    add(&query.native.id, &query.native.qualifiers, measured);
                }
            }
            (record, None) => {
                for sample in counted(record).iter().map(StatementPoint::sample) {
                    let query = &sample.identity;
                    let (row, amount) = (row.reference, total(sample, &RuntimeMetricKey::Duration).unwrap_or(0.0));
                    let failed = total(sample, &RuntimeMetricKey::Errors).filter(|runs| *runs > 0.0);
                    let measured = MeasuredRow { place: 0, amount, failed, row, counted: Some(query) };
                    add(&query.query_id, &query.qualifiers, measured);
                }
                let logged = record.operational().and_then(|row| logged_statement(&engine, row));
                if let Some(LoggedStatement { identity: query, elapsed_ms: amount }) = logged {
                    let measured = MeasuredRow { place: 0, amount, failed: None, row: row.reference, counted: None };
                    add(&query.query_id, &query.qualifiers, measured);
                }
            }
            _ => {}
        }
    }
    Ok(found.into_iter().map(|rows| StatementRows::costliest(rows, &recorded.texts)).collect())
}

#[derive(Clone, Copy)]
struct MeasuredRow<'a> {
    /// Of its query, if that decides which row comes first.
    place: usize,
    /// The time of its runs, or how many of them failed.
    amount: f64,
    failed: Option<f64>,
    row: &'a DiagnosticEvidenceRef,
    /// The one it counts. Its text is in another capture.
    counted: Option<&'a NativeQueryIdentity>,
}

impl StatementRows {
    fn costliest(mut rows: Vec<MeasuredRow<'_>>, texts: &[RecordedText]) -> Self {
        // Rows that arrive in another order have to give the same incident.
        let position = |of: &MeasuredRow<'_>| (of.row.batch_id.clone(), of.row.row_ordinal);
        rows.sort_by(|one, other| {
            let of_query = one.place.cmp(&other.place).then_with(|| other.amount.total_cmp(&one.amount));
            of_query.then_with(|| position(one).cmp(&position(other)))
        });
        let mut chosen = Self { measured: Vec::new(), definitions: Vec::new() };
        for MeasuredRow { row, counted, .. } in rows {
            if !chosen.measured.contains(row) {
                if chosen.measured.len() == MOST_ROWS {
                    continue;
                }
                chosen.measured.push(row.clone());
            }
            let text = texts.iter().find(|text| counted == Some(&text.query)).map(|text| &text.row);
            if let Some(text) = text.filter(|text| !chosen.definitions.contains(text))
                && chosen.definitions.len() < MOST_ROWS
            {
                chosen.definitions.push(text.clone());
            }
        }
        chosen
    }
}

fn is_of(
    history: &QueryHistoryDescription,
    runtime: &crate::telemetry::RuntimeMeasurement,
    recorded: &RecordedHour,
) -> Result<bool> {
    Ok(match history.population_binding.resolve(&runtime.key.native.qualifiers)? {
        QueryExecutionPopulation::Unknown => false,
        QueryExecutionPopulation::Unpartitioned => recorded.history == CollectedQueryPopulation::Unpartitioned,
        QueryExecutionPopulation::Population(of) => {
            matches!(&recorded.history, CollectedQueryPopulation::Population { identity } if identity == of)
        }
    })
}

fn time<Pages>(row: &RuntimeMeasurement<Pages>) -> f64 {
    let average = row.metric(&RuntimeMetricKey::Duration).and_then(|duration| duration.average);
    average.unwrap_or(0.0) * row.executions.get() as f64
}

/// Since the server began to count. It only decides which entry of the same statement comes first, and whether any run of
/// it failed.
fn total(sample: &StatementCounterSample, key: &RuntimeMetricKey) -> Option<f64> {
    sample.totals.iter().find(|counter| counter.key == *key)?.total.exact_real()
}

#[cfg(test)]
mod tests;
