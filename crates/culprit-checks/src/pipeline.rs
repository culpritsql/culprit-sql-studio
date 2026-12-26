//! Pure portable pipeline stages: snapshot preparation, check-evidence gating, and post-refinement ranking.

use culprit_check_kit::{Findings, query_health::InflatedLockTime};
use culprit_model::check_evidence::{CheckAssessment, CheckEvidence, CheckStatus};
use culprit_model::finding::{Actionability, CheckInfo, Finding, LockedCheck};
use culprit_model::i18n::Message;
use culprit_model::time::MeasurementContext;
use culprit_model::waits::{RecordedWait, WaitClass};
use culprit_model::workload::{RuntimePopulationCatalog, Workload};
use culprit_model::{
    Capability, CheckId, CollectorNote, EngineRefusal, IndexState, LocalizedText, MeasurementScope, Profile,
    ServerInfo, Severity, SourceId, SourceOutcome, SourceState, WorkloadKind, message,
};

use crate::refine::PortableFacts;

/// Outcome of validating a snapshot's workload measurement scope and database identity.
pub enum MeasurementDecision {
    /// No identified measurement context is present.
    Unchanged,
    /// Drop the workload and append this collector note explaining why it was excluded.
    DropWorkload(CollectorNote),
    /// Replace `workload.window_hours` with the validated period length.
    SetWindowHours(Option<f64>),
}

/// A workload is graded on its own period fields; this checks what they add up to. One that doesn't isolate this
/// database, or that names another, is left unassessed; a length nobody can stand behind (bounds the wrong way round,
/// or a window whose bounds and length disagree) is unknown, not a rate's denominator.
pub fn evaluate_measurement_context(
    context: Option<MeasurementContext>,
    names_this_database: bool,
) -> MeasurementDecision {
    let Some(context) = context else { return MeasurementDecision::Unchanged };
    let reason = if context.scope != MeasurementScope::Database {
        Some(message!("pipeline.note.workload_not_isolated"))
    } else if !names_this_database {
        Some(message!("pipeline.note.workload_of_another_database"))
    } else {
        None
    };
    if let Some(message) = reason {
        return MeasurementDecision::DropWorkload(CollectorNote::recorded("workload", message));
    }
    MeasurementDecision::SetWindowHours(context.period.hours())
}

/// A positive observed group remains usable without becoming a complete replica inventory or an absence claim.
pub fn qualify_runtime_populations(catalog: Option<&RuntimePopulationCatalog>, sources: &mut Vec<SourceOutcome>) {
    let Some(catalog) = catalog.filter(|catalog| catalog.is_valid() && !catalog.has_complete_membership()) else {
        return;
    };
    let Ok(source) = SourceId::parse(&catalog.source) else { return };
    let reason = message!("pipeline.note.runtime_population_observed");
    if let Some(outcome) = sources.iter_mut().find(|outcome| outcome.source == source) {
        if matches!(outcome.state, SourceState::Collected | SourceState::Empty) {
            outcome.state = SourceState::Partial;
            outcome.reason = Some(reason.into());
        }
    } else {
        sources.push(SourceOutcome { source, state: SourceState::Partial, reason: Some(LocalizedText::new(reason)) });
    }
}

/// Fill one index's state and maintenance flag from the engine profile's inactive-index policy. Only the read of the index
/// can know about its build, so that stays.
pub fn prepare_index_state(
    is_disabled: bool,
    state: &mut Option<IndexState>,
    maintained: &mut Option<bool>,
    profile: &Profile,
    server: &ServerInfo,
) {
    let Ok(policy) = profile.server_policy(server) else {
        return;
    };
    *state = Some(match *state {
        Some(state) if state.is_unfinished() => state,
        _ if is_disabled => profile.inactive_index_state(policy),
        _ => IndexState::Active,
    });
    if maintained.is_none() {
        *maintained = match *state {
            Some(IndexState::Disabled) => Some(false),
            Some(IndexState::Invalid | IndexState::Building | IndexState::MaybeBuilding) => None,
            _ => Some(true),
        };
    }
}

/// Withdraw only actual measurements rejected by the source's timing rule.
/// Two recorded rows can share a statement identifier and still have different timings.
pub fn invalidate_inflated_lock_waits<P, C, V, W: RecordedWait, Wait>(
    workload: Option<&mut Workload<P, C, V, W>>,
    waits: &mut Vec<Wait>,
    notes: &mut Vec<CollectorNote>,
    timing: &InflatedLockTime,
    wait_category: impl Fn(&Wait) -> &str,
) {
    let Some(workload) = workload else { return };
    let mut withdrawn = 0;
    for query in &mut workload.queries {
        if timing.counts_run(query) {
            query.invalidate_wait_class(WaitClass::Lock);
            withdrawn += 1;
        }
    }
    if withdrawn == 0 {
        return;
    }
    if workload.kind() == Some(WorkloadKind::SlowLog) {
        waits.retain(|w| WaitClass::from_label(wait_category(w)) != Some(WaitClass::Lock));
    }
    notes.push(CollectorNote::recorded("workload", (timing.note)(withdrawn)));
}

/// Findings before refinement, with one assessment for every applicable check in registration order.
pub struct Detection<Output> {
    /// Includes locked and non-applicable registrations in the same order used for detection.
    pub registered_checks: Vec<String>,
    pub findings: Vec<Output>,
    pub locked: Vec<LockedCheck>,
    pub assessments: Vec<CheckAssessment>,
}

/// A finding credits its declared check. Its subject ID can belong to a shared finding family.
pub fn verify_finding_owners<'a, Facts: 'a>(
    check: &CheckId,
    findings: impl IntoIterator<Item = &'a Finding<Facts>>,
) -> culprit_model::Result<()> {
    if findings.into_iter().any(|finding| &finding.check != check) {
        return Err(EngineRefusal::InvalidSource.into());
    }
    Ok(())
}

pub fn missing_capabilities(info: &CheckInfo, server: &ServerInfo) -> Vec<Capability> {
    info.requires.iter().copied().filter(|capability| !server.has(*capability)).collect()
}

/// Apply the same eligibility, evidence and output checks to registered diagnoses and host extensions.
/// Partial evidence can establish a positive result, but cannot certify absence.
pub fn detect<Slot, Output: culprit_model::EngineOwners<culprit_model::EngineId>>(
    checks: &[Slot],
    server: &ServerInfo,
    roster: &culprit_model::Roster,
    describe: impl Fn(&Slot) -> culprit_model::Result<CheckInfo>,
    evidence: impl Fn(&Slot) -> CheckEvidence,
    run: impl Fn(&Slot) -> culprit_model::Result<Findings<Output>>,
) -> culprit_model::Result<Detection<Output>> {
    roster.require(&server.engine)?;
    let mut findings = Vec::new();
    let mut locked = Vec::new();
    let mut registered_checks = Vec::with_capacity(checks.len());
    let mut assessments = Vec::with_capacity(checks.len());
    for check in checks {
        let info = describe(check)?;
        registered_checks.push(info.id.as_str().to_owned());
        if !info.engines.contains(&server.engine) {
            continue;
        }
        let missing = missing_capabilities(&info, server);
        if !missing.is_empty() {
            let (assessment, lock) = missing_capabilities_assessment(info, missing, server);
            assessments.push(assessment);
            locked.push(lock);
            continue;
        }
        let mut assessment = CheckAssessment {
            check: info.id,
            title: info.title,
            status: CheckStatus::Assessed,
            reason: None,
            reason_about: Vec::new(),
            assessed_queries: Vec::new(),
            unlisted: Vec::new(),
            limits: Vec::new(),
        };
        if apply_check_evidence(&mut assessment, evidence(check)) {
            let emitted = run(check)?;
            roster.admit_value(&emitted.listed)?;
            findings.extend(emitted.listed);
            assessment.unlisted = emitted.unlisted;
            assessment.limits = emitted.limits;
        }
        assessments.push(assessment);
    }
    Ok(Detection { registered_checks, findings, locked, assessments })
}

/// Build the unavailable assessment and locked-check entry when a check's required capabilities were not collected.
fn missing_capabilities_assessment(
    info: CheckInfo,
    missing: Vec<Capability>,
    server: &ServerInfo,
) -> (CheckAssessment, LockedCheck) {
    let reason = missing
        .iter()
        .map(|c| {
            server
                .missing
                .iter()
                .find(|m| m.capability == *c)
                .map(|m| m.reason.message())
                .unwrap_or_else(|| message!("pipeline.not_collected", capability = format!("{c:?}")))
        })
        .collect::<Vec<_>>();
    let assessment = CheckAssessment {
        check: info.id.clone(),
        title: info.title.clone(),
        status: CheckStatus::Unavailable,
        reason: Some(Message::paragraph(reason).into()),
        reason_about: Vec::new(),
        assessed_queries: Vec::new(),
        unlisted: Vec::new(),
        limits: Vec::new(),
    };
    (assessment, LockedCheck { check: info, missing })
}

/// Apply one check's evidence assessment and return whether the check should execute.
fn apply_check_evidence(assessment: &mut CheckAssessment, evidence: CheckEvidence) -> bool {
    match evidence {
        CheckEvidence::Available => {}
        CheckEvidence::OfWholeServer(text) => assessment.reason = Some(text),
        CheckEvidence::Unavailable(reason) => {
            assessment.status = CheckStatus::Unavailable;
            assessment.reason = Some(reason);
        }
        CheckEvidence::Insufficient(reason) => {
            assessment.status = CheckStatus::InsufficientEvidence;
            assessment.reason = Some(reason);
        }
        CheckEvidence::Queries { assessed, reason } => {
            if reason.is_some() {
                assessment.status = CheckStatus::InsufficientEvidence;
            }
            assessment.reason = reason;
            assessment.assessed_queries = assessed;
        }
        CheckEvidence::AllBut { findings, reason } => {
            assessment.status = CheckStatus::InsufficientEvidence;
            assessment.reason = Some(reason);
            assessment.reason_about = findings;
        }
        CheckEvidence::NotApplicable(reason) => {
            assessment.status = CheckStatus::NotApplicable;
            assessment.reason = Some(reason);
        }
    }
    !matches!(assessment.status, CheckStatus::Unavailable | CheckStatus::NotApplicable)
}

/// Finalize post-refinement finding fields and rank findings into report order.
///
/// Active findings rank first, then by severity, then by impact score. `by_first_scan` says whether a last run is only
/// the first scan of the workload.
pub fn finalize_and_rank_findings<T, Facts: PortableFacts>(
    findings: &mut [T],
    mut portable_mut: impl FnMut(&mut T) -> &mut Finding<Facts>,
    portable: impl Fn(&T) -> &Finding<Facts>,
    by_first_scan: impl Fn(&str) -> bool,
) {
    for item in findings.iter_mut() {
        let f = portable_mut(item);
        f.facts.portable_mut().plan_timeline = None;
        f.facts.portable_mut().last_seen_by_first_scan =
            f.inactive && f.last_seen.as_ref().is_some_and(|last| by_first_scan(last.as_str()));
        culprit_check_kit::recipes::drop_unused_recipes(f, |facts| &mut facts.portable_mut().messages);
        f.actionability = if f.inactive {
            Actionability::History
        } else if f.actionability == Actionability::OptionalImprovement {
            if f.severity == Severity::Low { Actionability::OptionalImprovement } else { Actionability::NeedsAttention }
        } else {
            f.actionability
        };
    }
    crate::rank_by(findings, portable);
}

/// Mark every check assessment that produced at least one finding, or knows of one that the report doesn't list.
pub fn finalize_check_assessments<T, Facts>(
    assessments: &mut [CheckAssessment],
    findings: &[T],
    portable: impl Fn(&T) -> &Finding<Facts>,
) {
    for assessment in assessments {
        if !assessment.unlisted.is_empty() || findings.iter().any(|f| portable(f).check == assessment.check) {
            // The finding itself says what it's about. Beside a finding, a reason means that something wasn't read.
            if assessment.status == CheckStatus::Assessed {
                assessment.reason = None;
            }
            assessment.status = CheckStatus::Findings;
        }
    }
}

#[cfg(test)]
mod tests;
