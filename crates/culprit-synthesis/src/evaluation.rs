//! One compact inventory retains assessment and lock coverage even when there are no findings.
use culprit_model::{
    CheckAssessment, CheckStatus, ResolvedEngine, Result,
    derived_diagnosis::DerivedCheckEvaluation,
    error_detail::DeliveryProblem,
    finding::LockedCheck,
    locate_error,
    sql::{ProseSource, redact_prose_for_grammar},
};
pub use culprit_protocol::{AssessedChecks, EvaluationSink};
use culprit_protocol::{
    derived_diagnosis::{DerivedFindingAssessment, DerivedFindingEvaluations, MAX_DERIVED_CHECK_STATES},
    synthesis_output_budget::evaluations_fit,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct Evaluations {
    output: DerivedFindingEvaluations,
}

impl EvaluationSink for Evaluations {
    fn record(&mut self, checks: AssessedChecks<'_>) -> Result<()> {
        let AssessedChecks { owner, input, scope, assessments, locked, limitations, catalog_inputs } = checks;
        let next = self.output.assessment_count.checked_add(1).ok_or_else(capacity)?;
        if assessments.len() > MAX_DERIVED_CHECK_STATES || locked.len() > MAX_DERIVED_CHECK_STATES {
            self.output.assessment_count = next;
            return self.omit();
        }
        let states = check_states(assessments, locked, owner)?;
        let checkpoint = self.output.checks.len();
        let mut assessment = DerivedFindingAssessment {
            input,
            scope,
            checks: Vec::with_capacity(states.len()),
            limitations,
            catalog_inputs: catalog_inputs.to_vec(),
        };
        for state in states {
            assessment.checks.push(self.index(state)?);
        }
        self.output.assessment_count = next;
        self.output.assessments.push(assessment);
        if self.output.checks.len() > MAX_DERIVED_CHECK_STATES || !evaluations_fit(&self.output) {
            self.output.assessments.pop();
            self.output.checks.truncate(checkpoint);
            self.omit()?;
        }
        Ok(())
    }
}

impl Evaluations {
    fn omit(&mut self) -> Result<()> {
        self.output.omitted_assessments = self.output.omitted_assessments.checked_add(1).ok_or_else(capacity)?;
        Ok(())
    }
    fn index(&mut self, state: DerivedCheckEvaluation) -> Result<u16> {
        if let Some(index) = self.output.checks.iter().position(|existing| *existing == state) {
            return index.try_into().map_err(|_| capacity());
        }
        let index = self.output.checks.len().try_into().map_err(|_| capacity())?;
        self.output.checks.push(state);
        Ok(index)
    }
    pub fn finish(self) -> DerivedFindingEvaluations {
        self.output
    }
}

fn capacity() -> culprit_model::Error {
    DeliveryProblem::Capacity.error()
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

/// Assessment wording and missing-capability locks are two facets of the same pipeline check.
/// Preserve their one coherent Unavailable state; contradictory or repeated facets still refuse.
fn check_states(
    assessments: &[CheckAssessment],
    locked: &[LockedCheck],
    engine: ResolvedEngine,
) -> Result<Vec<DerivedCheckEvaluation>> {
    let mut states = Vec::new();
    let mut positions = BTreeMap::new();
    for assessment in assessments {
        if positions.insert(assessment.check.as_str(), states.len()).is_some() {
            return Err(locate_error!(invalid()));
        }
        states.push(DerivedCheckEvaluation {
            check: assessment.check.clone(),
            status: assessment.status,
            reason: assessment
                .reason
                .as_ref()
                .map(|reason| redact_prose_for_grammar(reason, engine.grammar(), ProseSource::Engine)),
            missing: vec![],
            assessed_queries: assessment.assessed_queries.len().try_into().map_err(|_| capacity())?,
        });
    }
    let mut locks = BTreeSet::new();
    for lock in locked {
        if !locks.insert(lock.check.id.as_str()) {
            return Err(locate_error!(invalid()));
        }
        if let Some(position) = positions.get(lock.check.id.as_str()) {
            let state = states.get_mut(*position).ok_or_else(|| locate_error!(invalid()))?;
            if state.status != CheckStatus::Unavailable || state.assessed_queries != 0 {
                return Err(locate_error!(invalid()));
            }
            state.missing = lock.missing.clone();
        } else {
            positions.insert(lock.check.id.as_str(), states.len());
            states.push(DerivedCheckEvaluation {
                check: lock.check.id.to_string(),
                status: CheckStatus::Unavailable,
                reason: None,
                missing: lock.missing.clone(),
                assessed_queries: 0,
            });
        }
    }
    Ok(states)
}
