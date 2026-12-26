//! Evidence a check must have before a missing finding can count as a fix.
use culprit_model::{
    Profile,
    check_evidence::{CheckAssessment, CheckStatus},
    finding::LockedCheck,
    refinement::{RefinementDecision, RefinementOutcome},
    reports::digest::PlanBaseline,
    t,
};

/// Only an engine that understands the retained baseline may confirm recovery.
pub enum PlanRecovery {
    Unsupported,
    Unproven(String),
    Confirmed,
}

pub struct Coverage<'a> {
    pub locked: &'a [LockedCheck],
    pub assessments: &'a [CheckAssessment],
    pub refinement: &'a [RefinementDecision],
    /// The profile of the scan's engine, which has its own names for some of its sources.
    pub profile: Option<&'a Profile>,
}

impl Coverage<'_> {
    /// Why a missing finding cannot establish a clean result for this check. A partial source can still yield
    /// positive findings, so a `Findings` assessment with a reason retains that incomplete-evidence account.
    pub fn check_absence_problem(&self, check: &str) -> Option<String> {
        self.query_coverage_problem(check, &[])
    }

    fn query_coverage_problem(&self, check: &str, queries: &[&str]) -> Option<String> {
        if let Some(lock) = self.locked.iter().find(|l| l.check.id.as_str() == check) {
            let names: Vec<_> = lock.missing.iter().map(|source| source.label_for_profile(self.profile)).collect();
            return Some(if names.is_empty() {
                t!("model.absence.capability_missing")
            } else {
                t!("model.absence.needs", capabilities = culprit_model::format::list(&names))
            });
        }
        let Some(assessment) = CheckAssessment::unique(self.assessments, check) else {
            return Some(t!("model.absence.check_not_run"));
        };
        // A partial assessment can still establish the precise statements that were observed.
        if !queries.is_empty() && !assessment.assessed_queries.is_empty() {
            if queries.iter().any(|q| !assessment.assessed_queries.iter().any(|id| id == q)) {
                return Some(t!("model.absence.statement_unmeasured"));
            }
            if matches!(assessment.status, CheckStatus::InsufficientEvidence | CheckStatus::Findings) {
                return None;
            }
        }
        if assessment.status.shows_absence(assessment.reason.is_some()) {
            return None;
        }
        let unexplained = || t!("model.absence.evidence_incomplete");
        Some(assessment.reason.as_ref().map_or_else(unexplained, ToString::to_string))
    }

    /// A retained baseline can establish recovery even after the earlier plan leaves the current window.
    pub fn finding_absence_problem(
        &self,
        finding: &str,
        check: &str,
        queries: &[&str],
        baseline: Option<&PlanBaseline>,
        recovery: impl FnOnce(&PlanBaseline) -> PlanRecovery,
    ) -> Option<String> {
        if let Some(baseline) = baseline.filter(|_| !self.is_unlisted(finding)) {
            // This bypasses only the missing historical comparison, never a locked, unrun or failed check.
            if queries != [baseline.query.as_str()]
                || self.locked.iter().any(|l| l.check.id.as_str() == check)
                || CheckAssessment::unique(self.assessments, check).is_none_or(|a| a.status == CheckStatus::Unavailable)
            {
                return Some(t!("model.absence.plan_regression_unassessed"));
            }
            return match recovery(baseline) {
                PlanRecovery::Unsupported => Some(t!("model.absence.plan_regression_unassessed")),
                PlanRecovery::Unproven(reason) => Some(reason),
                PlanRecovery::Confirmed => None,
            }
            .or_else(|| self.refinement_absence_problem(finding));
        }
        // A reason about other findings says nothing against this one, which the check judged in full.
        let doubted = CheckAssessment::unique(self.assessments, check).is_none_or(|it| it.doubts(finding));
        self.unlisted_problem(finding)
            .or_else(|| self.query_coverage_problem(check, queries).filter(|_| doubted))
            .or_else(|| self.refinement_absence_problem(finding))
    }

    /// The check still found it, but the report had no room for it.
    fn unlisted_problem(&self, finding: &str) -> Option<String> {
        self.is_unlisted(finding).then(|| t!("model.absence.unlisted"))
    }

    pub fn is_unlisted(&self, finding: &str) -> bool {
        self.assessments.iter().any(|assessment| assessment.unlisted.iter().any(|id| id.as_str() == finding))
    }

    fn refinement_absence_problem(&self, finding: &str) -> Option<String> {
        self.refinement
            .iter()
            .any(|decision| {
                decision.finding == finding
                    && matches!(
                        decision.outcome,
                        RefinementOutcome::Absorbed { .. } | RefinementOutcome::Covered { .. }
                    )
            })
            .then(|| t!("model.absence.combined"))
    }
}
