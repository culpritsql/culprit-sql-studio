//! Pure portable pipeline stages: snapshot preparation, check-evidence gating, and post-refinement ranking.

use culprit_model::catalog::IndexStat;
use culprit_model::check_evidence::{CheckAssessment, CheckEvidence, CheckStatus};
use culprit_model::finding::{Actionability, CheckInfo, Finding, LockedCheck};
use culprit_model::time::MeasurementContext;
use culprit_model::waits::{RecordedWait, WaitClass};
use culprit_model::workload::{QueryStat, RuntimePopulationCatalog, Workload};
use culprit_model::{
    Capability, CollectorNote, IndexState, LocalizedText, MeasurementScope, Profile, ServerInfo, Severity, SourceId,
    SourceOutcome, SourceState, WorkloadKind, message, t,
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
        Some(t!("pipeline.note.workload_not_isolated"))
    } else if !names_this_database {
        Some(t!("pipeline.note.workload_of_another_database"))
    } else {
        None
    };
    if let Some(message) = reason {
        return MeasurementDecision::DropWorkload(CollectorNote {
            collector: "workload".into(),
            message: LocalizedText::raw(message),
            table: None,
        });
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

/// Fill one index's state and maintenance flag from the engine profile's inactive-index policy.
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
    *state = Some(if is_disabled { profile.inactive_index_state(policy) } else { IndexState::Active });
    if maintained.is_none() {
        *maintained = match *state {
            Some(IndexState::Disabled) => Some(false),
            Some(IndexState::Invalid) => None,
            _ => Some(true),
        };
    }
}

/// Fill each portable index's state and maintenance flag from the engine profile's inactive-index policy.
pub fn prepare_index_states<'a>(
    indexes: impl IntoIterator<Item = &'a mut IndexStat>,
    profile: &Profile,
    server: &ServerInfo,
) {
    for index in indexes {
        prepare_index_state(index.is_disabled, &mut index.state, &mut index.maintained, profile, server);
    }
}

/// Withdraw lock-wait measurements on queries where the host predicate reports that the source counted the whole run
/// as lock time, clearing slow-log lock waits and recording the host-supplied collector note.
pub fn invalidate_inflated_lock_waits<P, C, V, W: RecordedWait, T, Wait>(
    workload: Option<&mut Workload<P, C, V, W, T>>,
    waits: &mut Vec<Wait>,
    notes: &mut Vec<CollectorNote>,
    counts_run: impl Fn(&QueryStat<P, C, V, W, T>) -> bool,
    wait_category: impl Fn(&Wait) -> &str,
    note_message: impl FnOnce(usize) -> String,
) {
    let Some(workload) = workload else { return };
    let logged_runs = workload.kind() == Some(WorkloadKind::SlowLog);
    let inflated: Vec<String> = workload
        .queries
        .iter()
        .filter(|q| counts_run(q))
        .filter(|q| q.observed_wait_ms(WaitClass::Lock).is_some())
        .map(|q| q.id.clone())
        .collect();
    if inflated.is_empty() {
        return;
    }
    for q in workload.queries.iter_mut().filter(|q| inflated.contains(&q.id)) {
        q.invalidate_wait_class(WaitClass::Lock);
    }
    if logged_runs {
        waits.retain(|w| WaitClass::from_label(wait_category(w)) != Some(WaitClass::Lock));
    }
    notes.push(CollectorNote {
        collector: "workload".into(),
        message: LocalizedText::raw(note_message(inflated.len())),
        table: None,
    });
}

/// Build the unavailable assessment and locked-check entry when a check's required capabilities were not collected.
pub fn missing_capabilities_assessment(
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
                .map(|m| m.reason.to_string())
                .unwrap_or_else(|| t!("pipeline.not_collected", capability = format!("{c:?}")))
        })
        .collect::<Vec<_>>()
        .join(" ");
    let assessment = CheckAssessment {
        check: info.id.to_string(),
        title: info.title.clone(),
        status: CheckStatus::Unavailable,
        reason: Some(reason),
        assessed_queries: Vec::new(),
    };
    (assessment, LockedCheck { check: info, missing })
}

/// Apply one check's evidence assessment and return whether the check should execute.
pub fn apply_check_evidence(assessment: &mut CheckAssessment, evidence: CheckEvidence) -> bool {
    match evidence {
        CheckEvidence::Available => {}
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
        CheckEvidence::NotApplicable(reason) => {
            assessment.status = CheckStatus::NotApplicable;
            assessment.reason = Some(reason);
        }
    }
    !matches!(assessment.status, CheckStatus::Unavailable | CheckStatus::NotApplicable)
}

/// Finalize post-refinement finding fields and rank findings into report order.
///
/// Active findings rank first, then by severity, then by impact score.
pub fn finalize_and_rank_findings<T, Facts: PortableFacts>(
    findings: &mut [T],
    mut portable_mut: impl FnMut(&mut T) -> &mut Finding<Facts>,
    portable: impl Fn(&T) -> &Finding<Facts>,
) {
    for item in findings.iter_mut() {
        let f = portable_mut(item);
        f.facts.portable_mut().plan_timeline = None;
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

/// Mark every check assessment that produced at least one finding.
pub fn finalize_check_assessments<T, Facts>(
    assessments: &mut [CheckAssessment],
    findings: &[T],
    portable: impl Fn(&T) -> &Finding<Facts>,
) {
    for assessment in assessments {
        if findings.iter().any(|f| *portable(f).check == *assessment.check) {
            assessment.status = CheckStatus::Findings;
        }
    }
}
