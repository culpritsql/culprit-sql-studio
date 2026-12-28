//! Compact evaluation survives zero findings for native query populations and ordinary configuration inputs.
use super::{
    DerivedInputReference, DerivedLeftOut, MAX_DERIVED_CHECK_STATES, MAX_DERIVED_EVALUATION_BYTES,
    MAX_DERIVED_RECORD_BYTES, MAX_DERIVED_ROWS,
};
use culprit_model::derived_diagnosis::{
    CollectedAnalysisLimit, CollectedQueryPopulation, DerivedCheckEvaluation, DerivedInputRole,
    valid_derived_label as label,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// The captured input assessed by the installed checks; settings never impersonate query history.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedFindingScope {
    QueryHistory {
        population: CollectedQueryPopulation,
    },
    Settings,
    /// Native cumulative points were assessed without pretending that their missing definitions are query history.
    StatementCounters,
    /// Database-scoped operational, cleanup, or plan-cache point observations assessed without query history.
    Operational,
    /// Standalone database catalog, index, constraint, or statistics snapshots assessed without query history.
    Catalog,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedFindingAssessment {
    /// Position in the description's authenticated capture inputs.
    pub input: u16,
    pub scope: DerivedFindingScope,
    /// Positions in the shared check-state inventory. A locked state is explicitly Unavailable.
    pub checks: Vec<u16>,
    pub limitations: Vec<CollectedAnalysisLimit>,
    /// Selected catalog captures only; each input keeps its independent acquisition clock.
    pub catalog_inputs: Vec<u16>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedFindingEvaluations {
    pub checks: Vec<DerivedCheckEvaluation>,
    pub assessments: Vec<DerivedFindingAssessment>,
    /// Entire assessed input-scope count, including explicitly omitted detail below.
    pub assessment_count: u32,
    pub omitted_assessments: u32,
}
impl DerivedFindingEvaluations {
    /// The checks that could have found something in at least one of the assessed inputs: when they don't list a
    /// finding, it wasn't there. Every other check doesn't say so, and neither does one that found more than it lists or
    /// whose finding wasn't saved.
    pub fn conclusive_checks(&self, left_out: Option<&DerivedLeftOut>) -> BTreeSet<String> {
        let was_saved = |check: &str| left_out.is_none_or(|left_out| !left_out.findings.contains_key(check));
        let lists_all = |id: &str| self.checks.iter().all(|check| check.check != id || check.unlisted == 0);
        let conclusive = self.checks.iter().filter(|check| check.status.shows_absence(check.reason.is_some()));
        conclusive.map(|check| check.check.clone()).filter(|check| was_saved(check) && lists_all(check)).collect()
    }

    pub fn is_valid_for(&self, inputs: &[DerivedInputReference]) -> bool {
        if self.assessment_count != (self.assessments.len() as u32).saturating_add(self.omitted_assessments)
            || self.checks.len() > MAX_DERIVED_CHECK_STATES
            || self.assessments.len() > MAX_DERIVED_ROWS
            || self.checks.iter().any(|check| {
                !label(&check.check)
                    || check.reason.as_ref().is_some_and(|reason| reason.len() > MAX_DERIVED_RECORD_BYTES)
            })
        {
            return false;
        }
        let mut scopes = BTreeSet::new();
        self.assessments.iter().all(|assessment| {
            usize::from(assessment.input) < inputs.len()
                && match &assessment.scope {
                    DerivedFindingScope::QueryHistory {
                        population: CollectedQueryPopulation::Population { identity },
                    } => identity.is_valid(),
                    DerivedFindingScope::QueryHistory { .. } => true,
                    DerivedFindingScope::StatementCounters | DerivedFindingScope::Operational => inputs
                        .get(usize::from(assessment.input))
                        .is_some_and(|input| input.role == DerivedInputRole::Observation),
                    DerivedFindingScope::Settings => {
                        inputs
                            .get(usize::from(assessment.input))
                            .is_some_and(|input| input.role == DerivedInputRole::Catalog)
                            && assessment.catalog_inputs.is_empty()
                    }
                    DerivedFindingScope::Catalog => inputs
                        .get(usize::from(assessment.input))
                        .is_some_and(|input| input.role == DerivedInputRole::Catalog),
                }
                && assessment.checks.iter().all(|index| usize::from(*index) < self.checks.len())
                && assessment.catalog_inputs.iter().all(|index| {
                    inputs.get(usize::from(*index)).is_some_and(|input| input.role == DerivedInputRole::Catalog)
                })
                && assessment.checks.iter().copied().collect::<BTreeSet<_>>().len() == assessment.checks.len()
                && assessment
                    .checks
                    .iter()
                    .filter_map(|index| self.checks.get(usize::from(*index)))
                    .map(|check| check.check.as_str())
                    .collect::<BTreeSet<_>>()
                    .len()
                    == assessment.checks.len()
                && serde_json::to_vec(&(assessment.input, &assessment.scope)).is_ok_and(|key| scopes.insert(key))
        }) && culprit_model::serialization::json_size(self, MAX_DERIVED_EVALUATION_BYTES).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::CheckStatus::{self, Assessed, Findings, InsufficientEvidence, NotApplicable, Unavailable};

    /// The archive compares two windows by these checks. A check that had nothing to look at says nothing about a
    /// finding it doesn't list, unless it could look at another input.
    #[test]
    fn only_a_check_that_could_look_shows_that_a_finding_is_gone() {
        let state = |check: &str, status: CheckStatus, reason: Option<&str>| DerivedCheckEvaluation {
            check: check.into(),
            status,
            reason: reason.map(Into::into),
            missing: Vec::new(),
            assessed_queries: 0,
            unlisted: 0,
        };
        let checks = vec![
            state("clean", Assessed, None),
            state("found", Findings, None),
            state("foreign", NotApplicable, None),
            state("partly", Findings, Some("one read failed")),
            state("locked", Unavailable, None),
            state("thin", InsufficientEvidence, Some("too few runs")),
            state("twice", Unavailable, None),
            state("twice", Assessed, None),
        ];
        let evaluations = DerivedFindingEvaluations { checks, ..Default::default() };
        assert!(evaluations.conclusive_checks(None).iter().eq(["clean", "foreign", "found", "twice"]));
        // One of its inputs has more cases than the check lists, and one of those may be the finding that is missing.
        let mut cut_short = evaluations.clone();
        cut_short.checks[6].unlisted = 3;
        assert!(cut_short.conclusive_checks(None).iter().eq(["clean", "foreign", "found"]));
        // One of its findings had no room, so nobody may take a finding that isn't there for a solved one.
        let left_out = DerivedLeftOut::new(1, 0, ["found"]);
        assert!(evaluations.conclusive_checks(left_out.as_ref()).iter().eq(["clean", "foreign", "twice"]));
    }
}
