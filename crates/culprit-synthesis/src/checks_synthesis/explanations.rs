//! Existing native interpreters own qualification and wording; this adapter only selects their exact original.
use culprit_core::evidence::NativeProjection;
use culprit_core::facts::EngineFact;
pub mod mssql;
mod mysql;
mod postgres;
use mssql::agent_steps;
mod clickhouse;
mod job_history;
mod sqlite;
mod yugabyte;
use super::incidents::resolve;
use super::*;
use culprit_core::{LocalCaptureAnalysisKind as Kind, LocalSnapshotReport, locate_error};
use culprit_evidence::original_projection::OriginalProjection;
use postgres::timescale;
#[derive(Default)]
pub struct Explanation {
    pub victim_summary: Option<String>,
    pub mechanism: Option<String>,
    pub action: Option<String>,
    pub verify: Option<String>,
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
        append_paragraph(&mut self.action, followup.action);
        append_paragraph(&mut self.verify, followup.verify);
        self.affected.extend(followup.affected);
        self.candidates.extend(followup.candidates);
        self.culprits.extend(followup.culprits);
        self.limitations.extend(followup.limitations);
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
            affected: vec![],
            candidates: vec![],
            culprits: vec![],
            limitations: vec![],
            context_evidence: vec![],
        }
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
pub mod commit_pipeline;
pub(super) mod source_answers;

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
        self.for_episode_impl(episode, Some(&culprit_portable_roster::builtin_roster()))
    }

    pub fn for_episode_in(&self, episode: &DiagnosticEpisode, roster: &Roster) -> Result<Explanation> {
        self.validate_selection(episode)?;
        // Job history and commit context may read beyond the report and the first basis.
        for original in self.originals {
            culprit_evidence::original_projection::admit_records_in(
                original.source(),
                original.records().iter().map(|row| row.row()),
                roster,
            )?;
        }
        self.for_episode_impl(episode, Some(roster))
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
                    DiagnosticReport::Blocking { .. } => culprit_checks::focused_blocking::validate(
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

    fn for_episode_impl(&self, episode: &DiagnosticEpisode, roster: Option<&Roster>) -> Result<Explanation> {
        let jobs = self.jobs.get_or_init(|| job_history::JobHistory::new(self.originals));
        let mut explanation = from_report(self.originals, episode, jobs, roster)?;
        source_answers::append(self.originals, episode, roster, &mut explanation)?;
        match roster {
            Some(roster) => {
                if let Some((basis, _)) = resolve(self.originals, &episode.first)? {
                    let owner = roster.require(&basis.source().target.engine())?;
                    commit_pipeline::append_in(self.originals, episode, owner, &mut explanation)?;
                }
            }
            None => return Err(EngineRefusal::InvalidSource.into()),
        }
        explanation.candidates = super::incidents::distinct(explanation.candidates)?;
        Ok(explanation)
    }
}

fn from_report(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    episode: &DiagnosticEpisode,
    jobs: &job_history::JobHistory<'_>,
    roster: Option<&Roster>,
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
        DiagnosticReport::CurrentRequestWork { .. } => current_work(original, position, engine.admitted_owner()?),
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
        _ => match original.source().observation.engine_scope() {
            Some(EngineFact::Mssql(fact)) => {
                mssql::focused_report(fact, report, original, position, engine.admitted_owner()?)
            }
            Some(EngineFact::Postgres(fact)) => postgres::focused_report(fact, report, original, position),
            Some(EngineFact::Mysql(fact)) => mysql::focused_report(fact, report, original, position),
            Some(EngineFact::Yugabyte(fact)) => yugabyte::focused_report(fact, report, original, position),
            Some(EngineFact::Sqlite(fact)) => sqlite::focused_report(fact, report, original, position),
            Some(EngineFact::Clickhouse(fact)) => clickhouse::focused_report(fact, report, original, position),
            None => Err(locate_error!(invalid())),
        },
    }
}
pub fn native_rows(original: &dyn OriginalProjection<NativeProjection>) -> Result<CapturedOperationalRead> {
    crate::original_projection::operational_read(original)
}
fn source(read: &CapturedOperationalRead, name: &str) -> Result<SourceOutcome> {
    let coverage = read.source_coverage(name).ok_or_else(|| locate_error!(invalid()))?;
    let rows = read.observations.iter().filter(|row| row.source == name).count();
    crate::collected_resources::read_outcome(coverage, rows, read.read_complete)
}
pub fn current_work(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    owner: ResolvedEngine,
) -> Result<Explanation> {
    let read = native_rows(original)?;
    let TelemetryRecord::Operational(point) = &original.records()[position].row().record else {
        return Err(locate_error!(invalid()));
    };
    let LocalSnapshotReport::CurrentRequestWork(report) =
        crate::operational_reports::explain(Kind::CurrentRequestWork, &read, owner)?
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
    blocking_impl(original, RetainedAccess::resolve(Some(&fixture_roster), original.source().target.engine())?)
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
    let report = match engine.roster() {
        Some(roster) => culprit_checks::focused_blocking::explain_in_roster(source, &rows, complete, roster)?,
        None => return Err(EngineRefusal::InvalidSource.into()),
    };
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
            if snapshot.coverage.error_code == Some(culprit_core::ErrorCode::PermissionDenied)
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
    let idle_with_open_tx = chain.head_kind == culprit_core::blocking::HeadKind::IdleInTransaction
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

    let is_object_data_lock = engine == culprit_core::engine_ids::MSSQL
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

fn chain_contains_session(node: &culprit_core::blocking::BlockNode, session_id: &str) -> bool {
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
        RetainedAccess::resolve(Some(&fixture_roster), original.source().target.engine())?,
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
    original_observation_impl(original, position, RetainedAccess::resolve(Some(roster), source.target.engine())?)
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
            SnapshotDataset::Cleanup => mssql::cleanup_point(record).is_some(),
            SnapshotDataset::NativeFailures => records.iter().all(|row| {
                row.row()
                    .record
                    .operational()
                    .and_then(|point| point.body.engine_fact())
                    .and_then(failure_context)
                    .is_some()
            }),
            SnapshotDataset::Operational if is_clickhouse_operational_source(&source.source) => {
                clickhouse::accepts_observation(source, record)
            }
            dataset => mssql::accepts_dataset_observation(dataset, fact),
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
        SnapshotDataset::Mssql(dataset) => {
            mssql::dataset_observation(dataset, original, position, engine.admitted_owner()?)
        }
        SnapshotDataset::Cleanup => match original
            .records()
            .get(position)
            .ok_or_else(|| locate_error!(invalid()))?
            .row()
            .record
            .operational()
            .and_then(|row| row.body.engine_fact())
        {
            Some(EngineFact::Mssql(_)) => mssql::cleanup_observation(original, position),
            _ => Err(locate_error!(invalid())),
        },
        SnapshotDataset::NativeFailures => native_failure_observation(original, position),
        SnapshotDataset::Operational if is_clickhouse_operational_source(&original.source().source) => {
            clickhouse::explain(original, position)
        }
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
    let mut graph = culprit_core::Deadlock::new(
        &original.source().source,
        Some(event.at.clone()),
        event.processes.clone(),
        event.resources.clone(),
    );
    culprit_core::deadlock::redact_in(&mut graph, engine.admitted_owner()?.spec());
    let mut actions = Vec::new();
    for fix in &graph.fixes {
        let entry = match &fix.sql {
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
            sql: DefinitionPayload::sql_with_grammar(statement, engine.admitted_owner()?.grammar()),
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

fn failure_context(fact: &EngineFact) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)> {
    match fact {
        EngineFact::Mssql(fact) => mssql::failure_context(fact),
        EngineFact::Mysql(fact) => mysql::failure_context(fact),
        EngineFact::Postgres(fact) => postgres::failure_context(fact),
        EngineFact::Yugabyte(fact) => yugabyte::failure_context(fact),
        EngineFact::Sqlite(fact) => sqlite::failure_context(fact),
        EngineFact::Clickhouse(fact) => clickhouse::failure_context(fact),
    }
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
        .and_then(failure_context)
        .ok_or_else(|| locate_error!(invalid()))?;
    let report = crate::collected_resources::native_failures_from_original(original)?;
    let Some(entry) = report.entries.iter().find(|entry| entry.position == row_position) else {
        return Ok(Explanation::default());
    };
    let mut explanation = Explanation::words(&entry.explanation, &entry.investigation, &entry.verify);
    explanation.victim_summary = Some(entry.title.clone());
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
