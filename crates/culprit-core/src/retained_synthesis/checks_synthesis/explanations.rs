//! Existing native interpreters own qualification and wording; this adapter only selects their exact original.
use crate::evidence::NativeProjection;
use crate::facts::EngineFact;
use crate::format;
use crate::t;
pub mod mssql;
pub(crate) use mssql::MssqlRetainedExplanation;
mod postgres;
use mssql::agent_steps;
mod job_history;
use super::incidents::resolve;
use super::{
    ActivityFrameRow, ActivityWaitOwner, Blocking, CapturedOperationalRead, DefinitionPayload,
    DerivedAttributionStatus, DerivedCaller, DerivedIncidentQuery, DiagnosticEpisode, DiagnosticLifecycle,
    DiagnosticOriginalCondition, DiagnosticReport, DiagnosticSignal, EngineId, FocusedRequestBinding,
    FocusedRequestMembership, IncidentHistoryEvidence, MAX_DERIVED_SQL_BYTES, NativeReadContext, ResolvedEngine,
    Result, RetainedAccess, Roster, SnapshotDataset, SourceOutcome, TelemetryRecord, invalid,
};
use crate::retained_synthesis::collected_evidence::native_operations::declared_meaning;
use crate::{LocalCaptureAnalysisKind as Kind, LocalSnapshotReport, locate_error};
use culprit_evidence::original_projection::{OriginalOwners, OriginalProjection};
use postgres::timescale;
#[derive(Default)]
pub struct Explanation {
    pub victim_summary: Option<String>,
    pub mechanism: Option<String>,
    pub action: Option<String>,
    pub verify: Option<String>,
    /// Catalog message whose render is `victim_summary`, when that prose is product wording.
    pub victim_message: Option<crate::i18n::Message>,
    /// Catalog message whose render is `mechanism`.
    pub mechanism_message: Option<crate::i18n::Message>,
    /// Catalog message whose render is `action`.
    pub action_message: Option<crate::i18n::Message>,
    /// Catalog messages whose renders are entries of `limitations`, in the same order when both were recorded together.
    pub limitation_messages: Vec<crate::i18n::Message>,
    pub affected: Vec<DerivedIncidentQuery>,
    pub candidates: Vec<DerivedIncidentQuery>,
    pub culprits: Vec<DerivedIncidentQuery>,
    pub limitations: Vec<String>,
    pub context_evidence: Vec<IncidentHistoryEvidence>,
}
impl Explanation {
    fn merge_followup(&mut self, followup: Self) {
        append_paragraph(&mut self.victim_summary, followup.victim_summary);
        append_paragraph(&mut self.mechanism, followup.mechanism);
        let previous_action = self.action.clone();
        append_paragraph(&mut self.action, followup.action);
        append_paragraph(&mut self.verify, followup.verify);
        append_message(&mut self.victim_message, followup.victim_message);
        append_message(&mut self.mechanism_message, followup.mechanism_message);
        if self.action_message.is_none()
            && followup.action_message.is_some()
            && let Some(previous) = previous_action.filter(|text| !text.is_empty())
        {
            self.action_message = Some(crate::i18n::Message::Text { text: previous });
        }
        append_message(&mut self.action_message, followup.action_message);
        self.affected.extend(followup.affected);
        self.candidates.extend(followup.candidates);
        self.culprits.extend(followup.culprits);
        self.limitations.extend(followup.limitations);
        self.limitation_messages.extend(followup.limitation_messages);
        self.context_evidence.extend(followup.context_evidence);
    }

    pub fn attribution_status(&self) -> DerivedAttributionStatus {
        if !self.culprits.is_empty() {
            DerivedAttributionStatus::Established
        } else if !self.candidates.is_empty() {
            DerivedAttributionStatus::CandidatesOnly
        } else {
            DerivedAttributionStatus::Unestablished
        }
    }
    fn words(explanation: &str, action: &str, verify: &str) -> Self {
        Self {
            victim_summary: None,
            mechanism: Some(explanation.into()),
            action: Some(action.into()),
            verify: Some(verify.into()),
            victim_message: None,
            mechanism_message: None,
            action_message: None,
            limitation_messages: vec![],
            affected: vec![],
            candidates: vec![],
            culprits: vec![],
            limitations: vec![],
            context_evidence: vec![],
        }
    }

    /// Append a recorded mechanism sentence. The stored prose stays the render of the recorded message.
    pub fn append_mechanism_message(&mut self, message: crate::i18n::Message) {
        let text = message.render();
        let previous = self.mechanism.clone();
        append_paragraph(&mut self.mechanism, Some(text));
        if self.mechanism_message.is_none()
            && let Some(previous) = previous.filter(|text| !text.is_empty())
        {
            self.mechanism_message = Some(previous.into());
        }
        append_message(&mut self.mechanism_message, Some(message));
    }
}

fn append_paragraph(existing: &mut Option<String>, additional: Option<String>) {
    let Some(additional) = additional else { return };
    match existing {
        Some(existing) => {
            existing.push_str("\n\n");
            existing.push_str(&additional);
        }
        None => *existing = Some(additional),
    }
}

fn append_message(existing: &mut Option<crate::i18n::Message>, additional: Option<crate::i18n::Message>) {
    let Some(additional) = additional else { return };
    *existing = Some(match existing.take() {
        Some(current) => crate::i18n::Message::sequence(vec![current, additional], "\n\n"),
        None => additional,
    });
}
pub mod commit_pipeline;
pub(super) mod source_answers;
#[cfg(test)]
mod tests;

pub struct IncidentExplanations<'a> {
    originals: &'a [&'a dyn OriginalProjection<NativeProjection>],
    jobs: std::sync::OnceLock<job_history::JobHistory<'a>>,
}

impl<'a> IncidentExplanations<'a> {
    pub fn new(originals: &'a [&'a dyn OriginalProjection<NativeProjection>]) -> Self {
        Self { originals, jobs: std::sync::OnceLock::new() }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_episode(&self, episode: &DiagnosticEpisode) -> Result<Explanation> {
        self.for_episode_impl(episode, &culprit_portable_roster::builtin_roster())
    }

    pub fn for_episode_in(&self, episode: &DiagnosticEpisode, roster: &Roster) -> Result<Explanation> {
        self.validate_selection(episode)?;
        // Job history and commit context may read beyond the report and the first basis.
        let mut owners = OriginalOwners::default();
        for original in self.originals {
            owners.include(original.source(), original.records().iter().map(|row| row.row()))?;
        }
        owners.admit(roster)?;
        self.for_episode_impl(episode, roster)
    }

    fn validate_selection(&self, episode: &DiagnosticEpisode) -> Result<()> {
        if let Some(report) = &episode.report {
            for reference in report.references() {
                resolve(self.originals, reference)?;
            }
            if let Some((original, position)) = resolve(self.originals, report.evidence())? {
                if !report.matches_observation(episode, original.source(), original.records()[position].row()) {
                    return Err(locate_error!(invalid()));
                }
                match report {
                    DiagnosticReport::Blocking { .. } => culprit_core::analysis::focused_blocking::validate(
                        original.source(),
                        &blocking_rows(original),
                        original.is_read_complete(),
                    )?,
                    DiagnosticReport::OriginalObservation { .. }
                        if !matches!(
                            episode.signal,
                            DiagnosticSignal::OriginalObservation {
                                condition: DiagnosticOriginalCondition::Provider { .. },
                                ..
                            }
                        ) =>
                    {
                        qualify_original_observation(original, position)?
                    }
                    _ => {}
                }
            }
        }
        resolve(self.originals, &episode.first)?;
        for (focus, answer) in source_answers::selected(episode) {
            source_answers::has_original(self.originals, focus, answer)?;
            for reference in answer.references() {
                resolve(self.originals, reference)?;
            }
        }
        Ok(())
    }

    fn for_episode_impl(&self, episode: &DiagnosticEpisode, roster: &Roster) -> Result<Explanation> {
        let jobs = self.jobs.get_or_init(|| job_history::JobHistory::new(self.originals));
        let mut explanation = from_report(self.originals, episode, jobs, roster)?;
        source_answers::append(self.originals, episode, roster, &mut explanation)?;
        if let Some((basis, _)) = resolve(self.originals, &episode.first)? {
            let owner = roster.require(&basis.source().target.engine())?;
            commit_pipeline::append_in(self.originals, episode, owner, &mut explanation)?;
        }
        explanation.candidates = super::incidents::distinct(explanation.candidates)?;
        Ok(explanation)
    }
}

fn from_report(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    episode: &DiagnosticEpisode,
    jobs: &job_history::JobHistory<'_>,
    roster: &Roster,
) -> Result<Explanation> {
    let Some(report) = &episode.report else { return Ok(Explanation::default()) };
    let reference = report.evidence();
    let Some((original, position)) = resolve(originals, reference)? else { return Ok(Explanation::default()) };
    let engine = RetainedAccess::resolve(roster, original.source().target.engine())?;
    if !report.matches_observation(episode, original.source(), original.records()[position].row()) {
        return Err(locate_error!(invalid()));
    }
    match report {
        DiagnosticReport::Blocking { .. } => blocking_impl(original, engine),
        DiagnosticReport::CurrentRequestWork { .. } => {
            current_work(original, position, engine.owner(), engine.roster())
        }
        DiagnosticReport::OriginalObservation { .. } => {
            if let DiagnosticSignal::OriginalObservation {
                condition: DiagnosticOriginalCondition::Provider { incident },
                ..
            } = &episode.signal
            {
                let mut explanation = Explanation::words(
                    &incident.title(),
                    &incident.next_step(episode.lifecycle),
                    &incident.verification(),
                );
                if let Some(detail) =
                    incident.describe_original(original.source(), &original.records()[position].row().record)
                {
                    append_paragraph(&mut explanation.mechanism, Some(detail.explanation));
                    if episode.lifecycle != DiagnosticLifecycle::Resolved
                        && let Some(action) = detail.investigation
                    {
                        explanation.action = Some(action);
                    }
                }
                jobs.annotate(original, position, &mut explanation)?;
                return Ok(explanation);
            }
            original_observation_impl(original, position, engine)
        }
        _ => original
            .source()
            .observation
            .engine_scope()
            .ok_or_else(|| locate_error!(invalid()))?
            .retained_focused_explanation(report, original, position, engine.owner(), engine.roster()),
    }
}
pub fn native_rows(original: &dyn OriginalProjection<NativeProjection>) -> Result<CapturedOperationalRead> {
    crate::retained_synthesis::original_projection::operational_read(original)
}
fn source(read: &CapturedOperationalRead, name: &str) -> Result<SourceOutcome> {
    let coverage = read.source_coverage(name).ok_or_else(|| locate_error!(invalid()))?;
    let rows = read.observations.iter().filter(|row| row.source == name).count();
    crate::retained_synthesis::collected_resources::read_outcome(coverage, rows, read.read_complete)
}
pub fn current_work(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    owner: ResolvedEngine,
    roster: &Roster,
) -> Result<Explanation> {
    let read = native_rows(original)?;
    let TelemetryRecord::Operational(point) = &original.records()[position].row().record else {
        return Err(locate_error!(invalid()));
    };
    let LocalSnapshotReport::CurrentRequestWork(report) = crate::retained_synthesis::operational_reports::explain_in(
        Kind::CurrentRequestWork,
        &read,
        owner,
        roster,
        &Default::default(),
    )?
    else {
        return Err(locate_error!(invalid()));
    };
    let mut explanation = report
        .entries
        .iter()
        .find(|entry| entry.observation_key == point.key)
        .map(|entry| Explanation::words(&entry.explanation, &entry.investigation, &entry.verify))
        .unwrap_or_default();
    explanation.limitations = report.limitations;
    Ok(explanation)
}

fn push_unique(values: &mut Vec<String>, value: String) {
    if !value.is_empty() && !values.contains(&value) {
        values.push(value);
    }
}
#[cfg(any(test, feature = "test-support"))]
pub fn blocking(original: &dyn OriginalProjection<NativeProjection>) -> Result<Explanation> {
    let fixture_roster = culprit_portable_roster::builtin_roster();
    blocking_impl(original, RetainedAccess::resolve(&fixture_roster, original.source().target.engine())?)
}

fn blocking_rows(original: &dyn OriginalProjection<NativeProjection>) -> Vec<ActivityFrameRow<'_>> {
    original
        .records()
        .iter()
        .filter_map(|row| match &row.row().record {
            TelemetryRecord::Activity(point) => Some(ActivityFrameRow { observation: point, reference: None }),
            _ => None,
        })
        .collect()
}

fn blocking_impl(
    original: &dyn OriginalProjection<NativeProjection>,
    engine: RetainedAccess<'_>,
) -> Result<Explanation> {
    let rows = blocking_rows(original);
    let source = original.source();
    let complete = original.is_read_complete();
    let report = culprit_core::analysis::focused_blocking::explain_in_roster(source, &rows, complete, engine.roster())?;
    let actors = super::causal_actors::blocking(original, &report)?;
    let mut explanation = Explanation::words(&report.summary, &report.investigation, &report.verify);
    let mut specialized = false;
    if let Some((_, result)) = original.source().observation.focused_blocking_result()
        && let Some(case) = report
            .metadata_queue
            .evidence
            .cascades
            .iter()
            .find(|case| case.affected.iter().any(|affected| affected.actor == result.focus.original.key))
        && let Some(words) = report.metadata_queue.explanations.iter().find(|words| words.key == case.key)
    {
        explanation.victim_summary = Some(words.victim_summary.clone());
        explanation.mechanism = Some(words.mechanism.clone());
        explanation.action = Some(words.investigation.clone());
        explanation.verify = Some(words.verify.clone());
        specialized = true;
    }
    if let Some((_, result)) = original.source().observation.focused_blocking_result()
        && let Some(case) =
            report.output_retention.evidence.cases.iter().find(|case| case.waiter == result.focus.original.key)
        && let Some(words) = report.output_retention.explanations.iter().find(|words| words.key == case.key)
    {
        explanation.victim_summary = Some(words.victim_summary.clone());
        explanation.mechanism = Some(words.mechanism.clone());
        explanation.action = Some(words.investigation.clone());
        explanation.verify = Some(words.verify.clone());
        specialized = true;
    }
    if !specialized && let Some(blocking) = &report.blocking {
        enrich_blocking_root_cause(original, &report.context, &rows, blocking, engine.id(), &mut explanation);
    }
    if let Some(progress) = &report.maintenance_progress {
        explanation.merge_followup(Explanation::words(
            &progress.explanation,
            &progress.investigation,
            &progress.verify,
        ));
    }
    explanation.culprits = actors.culprits;
    explanation.candidates = actors.candidates;
    explanation.limitations = report.limitations;
    explanation.limitations.extend(report.metadata_queue.limitations);
    explanation.limitations.extend(report.output_retention.limitations);
    Ok(explanation)
}

fn enrich_blocking_root_cause(
    original: &dyn OriginalProjection<NativeProjection>,
    context: &NativeReadContext,
    rows: &[ActivityFrameRow<'_>],
    blocking: &Blocking,
    engine: EngineId,
    explanation: &mut Explanation,
) {
    if !original.is_read_complete() || !context.has_qualified_local_owner() {
        return;
    }
    let chain = match original.source().observation.focused_blocking_result() {
        Some((snapshot, result)) => {
            if snapshot.coverage.error_code == Some(crate::ErrorCode::PermissionDenied)
                || result.binding != FocusedRequestBinding::Matched
                || result.membership != FocusedRequestMembership::Observed
            {
                return;
            }
            let victim = result.focus.original.key.session.id.as_str();
            blocking.chains.iter().find(|chain| chain_contains_session(&chain.tree, victim))
        }
        None => blocking.chains.first(),
    };
    let Some(chain) = chain else { return };

    let head_obs = chain.tree.owner.as_ref().and_then(ActivityWaitOwner::session).and_then(|identity| {
        let mut matches = rows.iter().filter(|row| row.observation.key.session == identity);
        let first = matches.next()?;
        matches.next().is_none().then_some(first.observation)
    });
    let idle_with_open_tx = chain.head_kind == crate::blocking::HeadKind::IdleInTransaction
        || head_obs.is_some_and(|obs| {
            let state = obs.state.to_ascii_lowercase();
            (obs.idle || state == "sleeping" || state.contains("idle in transaction"))
                && (obs.open_transactions.unwrap_or(0) > 0 || obs.transaction_age_ms.is_some())
        });

    if idle_with_open_tx {
        let tx_ms = chain
            .transaction_ms
            .or_else(|| head_obs.and_then(|obs| obs.transaction_age_ms.as_deref()?.parse::<f64>().ok()));
        let (has_age, duration) = match tx_ms.filter(|ms| ms.is_finite() && *ms >= 0.0) {
            Some(ms) => ("yes", format::duration(ms)),
            None => ("no", String::new()),
        };
        explanation.victim_summary = Some(t!(
            "view.blocking.synthesis.idle_transaction.victim",
            head = chain.head.as_str(),
            has_age = has_age,
            duration = duration.as_str()
        ));
        append_paragraph(
            &mut explanation.mechanism,
            Some(t!(
                "view.blocking.synthesis.idle_transaction.mechanism",
                head = chain.head.as_str(),
                n = chain.waiters,
                count = format::digits(chain.waiters.to_string())
            )),
        );
        append_paragraph(
            &mut explanation.action,
            Some(t!("view.blocking.synthesis.idle_transaction.action", head = chain.head.as_str())),
        );
    }

    let is_object_data_lock = engine == crate::engine_ids::MSSQL
        && chain
            .lock
            .as_ref()
            .and_then(|lock| lock.resource.as_deref())
            .is_some_and(|res| res.eq_ignore_ascii_case("OBJECT"))
        && !chain.wait_type.as_deref().is_some_and(|w| w.starts_with("LCK_M_SCH_"));
    if is_object_data_lock {
        let object = chain.lock.as_ref().and_then(|lock| lock.object.as_deref()).unwrap_or_default();
        let has_object = if object.is_empty() { "no" } else { "yes" };
        append_paragraph(
            &mut explanation.mechanism,
            Some(t!(
                "view.blocking.synthesis.object_escalation.mechanism",
                head = chain.head.as_str(),
                has_object = has_object,
                object = object
            )),
        );
        append_paragraph(&mut explanation.action, Some(t!("view.blocking.synthesis.object_escalation.action")));
    }
}

fn chain_contains_session(node: &crate::blocking::BlockNode, session_id: &str) -> bool {
    node.session == session_id || node.children.iter().any(|child| chain_contains_session(child, session_id))
}
#[cfg(any(test, feature = "test-support"))]
pub fn original_observation(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
) -> Result<Explanation> {
    let fixture_roster = culprit_portable_roster::builtin_roster();
    original_observation_impl(
        original,
        position,
        RetainedAccess::resolve(&fixture_roster, original.source().target.engine())?,
    )
}

pub fn original_observation_in(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    roster: &Roster,
) -> Result<Explanation> {
    qualify_original_observation(original, position)?;
    let source = original.source();
    let records = || original.records().iter().map(|row| row.row());
    culprit_evidence::original_projection::admit_records_in(source, records(), roster)?;
    original_observation_impl(original, position, RetainedAccess::resolve(roster, source.target.engine())?)
}

fn qualify_original_observation(original: &dyn OriginalProjection<NativeProjection>, position: usize) -> Result<()> {
    let source = original.source();
    let records = original.records();
    let record = &records.get(position).ok_or_else(|| locate_error!(invalid()))?.row().record;
    if source.observation.events().is_some() && !matches!(record, TelemetryRecord::Deadlock(_)) {
        return Err(locate_error!(invalid()));
    }
    let fact = record.operational().and_then(|row| row.body.engine_fact());
    if let Some(header) = source.observation.snapshot() {
        let valid = match header.dataset {
            SnapshotDataset::Cleanup => record.retained_cleanup_point().is_some(),
            SnapshotDataset::NativeFailures => records.iter().all(|row| {
                row.row()
                    .record
                    .operational()
                    .and_then(|point| point.body.engine_fact())
                    .and_then(EngineFact::retained_failure_context)
                    .is_some()
            }),
            SnapshotDataset::Operational => {
                declared_meaning(source)?.is_none_or(|meaning| meaning.accepts_original(source, record))
            }
            dataset @ SnapshotDataset::Mssql(_) => dataset.accepts_retained_observation(fact),
            _ => true,
        };
        if !valid {
            return Err(locate_error!(invalid()));
        }
    }
    culprit_evidence::original_projection::validate_native_records(source, records.iter().map(|row| row.row()))
}

fn original_observation_impl(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    engine: RetainedAccess<'_>,
) -> Result<Explanation> {
    if original.source().observation.events().is_some() {
        return deadlock_observation(original, position, engine);
    }
    let Some(header) = original.source().observation.snapshot() else { return Ok(Explanation::default()) };
    match header.dataset {
        dataset @ SnapshotDataset::Mssql(_) => dataset.explain_retained_observation(original, position, engine),
        SnapshotDataset::Cleanup => match original
            .records()
            .get(position)
            .ok_or_else(|| locate_error!(invalid()))?
            .row()
            .record
            .operational()
            .and_then(|row| row.body.engine_fact())
        {
            Some(fact) if fact.is_retained_cleanup_owner() => {
                TelemetryRecord::explain_retained_cleanup(original, position)
            }
            _ => Err(locate_error!(invalid())),
        },
        SnapshotDataset::NativeFailures => native_failure_observation(original, position),
        SnapshotDataset::Operational => match declared_meaning(original.source())? {
            Some(meaning) => Ok(meaning.explain_original(original, position)?.unwrap_or_default()),
            None => Ok(Explanation::default()),
        },
        _ => Ok(Explanation::default()),
    }
}

fn deadlock_observation(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    engine: RetainedAccess<'_>,
) -> Result<Explanation> {
    let TelemetryRecord::Deadlock(event) =
        &original.records().get(position).ok_or_else(|| locate_error!(invalid()))?.row().record
    else {
        return Err(locate_error!(invalid()));
    };
    let mut graph = crate::Deadlock::new(
        &original.source().source,
        Some(event.at.clone()),
        event.processes.clone(),
        event.resources.clone(),
    );
    let spec = engine.owner().spec();
    crate::deadlock::classify_in(spec, &mut graph);
    crate::deadlock::redact_in(&mut graph, spec);
    let mut actions = Vec::new();
    for fix in &graph.fixes {
        let entry = match fix.sql.as_ref().and_then(|sql| {
            culprit_model::present_advice(sql, culprit_model::AdviceDisclosure::Redacted, spec.dialect(), spec.grammar())
                .ok()
        }) {
            Some(sql) if !sql.trim().is_empty() => format!("{}: {}\n{}", fix.title, fix.detail, sql),
            _ => format!("{}: {}", fix.title, fix.detail),
        };
        push_unique(&mut actions, entry);
    }
    let reference = original.reference(position)?;
    let mut explanation = Explanation {
        victim_summary: (!graph.headline.trim().is_empty()).then_some(graph.headline),
        mechanism: (!graph.explanation.trim().is_empty()).then_some(graph.explanation),
        action: (!actions.is_empty()).then(|| actions.join("\n\n")),
        verify: Some(t!("check.deadlocks.verify.graph")),
        ..Default::default()
    };
    for process in &graph.processes {
        let Some(statement) =
            process.statement.as_deref().filter(|sql| !sql.trim().is_empty() && sql.len() <= MAX_DERIVED_SQL_BYTES)
        else {
            continue;
        };
        let query = DerivedIncidentQuery {
            causal_role: None,
            identity: None,
            sql: DefinitionPayload::sql_with_grammar(statement, engine.owner().grammar()),
            caller: None,
            evidence: vec![reference.clone()],
        };
        if process.victim {
            explanation.affected.push(query);
        } else {
            explanation.candidates.push(query);
        }
    }
    explanation.affected = super::incidents::distinct(explanation.affected)?;
    explanation.candidates = super::incidents::distinct(explanation.candidates)?;
    Ok(explanation)
}

fn native_failure_observation(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
) -> Result<Explanation> {
    let (row_position, candidate_sql, candidate_client) = original
        .records()
        .get(position)
        .and_then(|row| row.row().record.operational())
        .and_then(|point| point.body.engine_fact())
        .and_then(EngineFact::retained_failure_context)
        .ok_or_else(|| locate_error!(invalid()))?;
    let report = crate::retained_synthesis::collected_resources::native_failures_from_original(original)?;
    let Some(entry) = report.entries.iter().find(|entry| entry.position == row_position) else {
        return Ok(Explanation::default());
    };
    let mut explanation = Explanation::words(&entry.explanation, &entry.investigation, &entry.verify);
    explanation.victim_summary = Some(entry.title.clone());
    explanation.victim_message = entry.title_message.clone();
    explanation.limitations = report.limitations;
    if candidate_sql.is_available() || candidate_client.is_some() {
        let reference = original.reference(position)?;
        let caller = candidate_client
            .filter(|client| client.application.is_some() || client.user.is_some() || client.host.is_some())
            .map(|client| DerivedCaller { client: Some(client), session_context: None, evidence: reference.clone() });
        if candidate_sql.is_available() || caller.is_some() {
            explanation.candidates.push(DerivedIncidentQuery {
                causal_role: None,
                identity: None,
                sql: candidate_sql,
                caller,
                evidence: vec![reference],
            });
        }
    }
    Ok(explanation)
}
