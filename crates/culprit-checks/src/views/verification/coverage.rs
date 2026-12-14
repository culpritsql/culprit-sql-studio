//! Evidence a check must have before a missing finding can count as a fix.
use culprit_model::{
    Capability,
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
    pub capability_label: fn(Capability) -> String,
}

impl Coverage<'_> {
    /// Why a missing finding cannot establish a clean result for this check. A partial source can still yield
    /// positive findings, so a `Findings` assessment with a reason retains that incomplete-evidence account.
    pub fn check_absence_problem(&self, check: &str) -> Option<String> {
        if let Some(lock) = self.locked.iter().find(|l| l.check.id.as_str() == check) {
            let names: Vec<_> = lock.missing.iter().copied().map(self.capability_label).collect();
            return Some(if names.is_empty() {
                t!("model.absence.capability_missing")
            } else {
                t!("model.absence.needs", capabilities = culprit_model::format::list(&names))
            });
        }
        let Some(assessment) = self.assessments.iter().find(|a| a.check == check) else {
            return Some(t!("model.absence.check_not_run"));
        };

        match assessment.status {
            CheckStatus::Unavailable | CheckStatus::InsufficientEvidence => {
                Some(assessment.reason.clone().unwrap_or_else(|| t!("model.absence.evidence_incomplete")))
            }
            CheckStatus::Findings => assessment.reason.clone(),
            CheckStatus::Assessed | CheckStatus::NotApplicable => None,
        }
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
        if let Some(baseline) = baseline {
            // This bypasses only the missing historical comparison, never a locked, unrun or failed check.
            if queries != [baseline.query.as_str()]
                || self.locked.iter().any(|l| l.check.id.as_str() == check)
                || !self.assessments.iter().any(|a| a.check == check && a.status != CheckStatus::Unavailable)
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
        if self.assessments.iter().any(|a| {
            a.check == check
                && !a.assessed_queries.is_empty()
                && queries.iter().any(|q| !a.assessed_queries.iter().any(|id| id == q))
        }) {
            return Some(t!("model.absence.statement_unmeasured"));
        }
        let measured = !queries.is_empty()
            && !self.locked.iter().any(|l| l.check.id.as_str() == check)
            && self.assessments.iter().any(|a| {
                a.check == check
                    && matches!(a.status, CheckStatus::InsufficientEvidence | CheckStatus::Findings)
                    && queries.iter().all(|q| a.assessed_queries.iter().any(|id| id == q))
            });
        self.check_absence_problem(check).filter(|_| !measured).or_else(|| self.refinement_absence_problem(finding))
    }

    fn refinement_absence_problem(&self, finding: &str) -> Option<String> {
        self.refinement
            .iter()
            .any(|decision| {
                decision.finding.as_deref() == Some(finding)
                    && matches!(
                        decision.outcome,
                        RefinementOutcome::Absorbed { .. } | RefinementOutcome::Covered { .. }
                    )
            })
            .then(|| t!("model.absence.combined"))
    }
}
