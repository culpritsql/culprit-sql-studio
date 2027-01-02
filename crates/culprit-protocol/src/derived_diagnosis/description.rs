//! Portable replay description and its canonical input membership.
use super::{
    DerivedChangeEvaluation, DerivedFindingEvaluations, DerivedInputReference, DerivedLeftOut, MAX_DERIVED_ROWS,
    valid_derived_utc as utc,
};
use crate::{DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_SYNTHESIS_CAPTURES};
use culprit_model::{
    AnalysisOrigin, CheckStatus, ComponentVersion, ObservationBounds, Result,
    derived_diagnosis::{
        DerivedContextIssue, DerivedDiagnosisCounts, DerivedDisplayContext, DerivedOutputCoverage,
        DerivedOutputCoverageSet, valid_derived_label as label,
    },
    error_detail::DeliveryProblem,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use ts_rs::TS;

/// Which of the inputs was judged. The evaluations name it by this number, and the others by theirs.
pub const JUDGED_INPUT: u16 = 0;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedDiagnosisDescription {
    pub analysis_id: String,
    pub analyzer: ComponentVersion,
    pub rules_version: String,
    pub language: String,
    /// Explicitly approved labels remain available even when evaluation emits no rows.
    pub display: DerivedDisplayContext,
    pub recorded_at: String,
    /// When it happened: the server's time of what was judged. Older captures that it's compared with don't move it. Only
    /// with [`DerivedContextIssue::UnknownServerTime`], it's the time of the read.
    pub observed_from: String,
    pub observed_until: String,
    /// When the collector read what was judged, which says how fresh the answer is.
    pub judged_read_from: String,
    pub judged_read_until: String,
    pub inputs: Vec<DerivedInputReference>,
    pub origin: AnalysisOrigin,
    /// Completeness of the explicitly selected original inputs, never a healthy native population verdict.
    pub input_read_complete: bool,
    pub counts: DerivedDiagnosisCounts,
    pub output_coverage: DerivedOutputCoverageSet,
    pub finding_evaluations: DerivedFindingEvaluations,
    pub change_evaluations: Vec<DerivedChangeEvaluation>,
    pub context_issues: Vec<DerivedContextIssue>,
    /// What the analysis found and couldn't save.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub left_out: Option<DerivedLeftOut>,
}
impl DerivedDiagnosisDescription {
    pub fn expected_analysis_id(&self) -> Result<String> {
        culprit_model::Digest::id(&(
            "culprit-derived-analysis-v2",
            &self.analyzer,
            &self.rules_version,
            &self.display,
            &self.inputs,
            &self.context_issues,
            &self.change_evaluations,
            self.origin,
        ))
        .map(culprit_model::Digest::into_string)
        .map_err(|_| DeliveryProblem::InvalidContract.error())
    }
    pub fn is_valid(&self) -> bool {
        let mut refs = HashSet::new();
        self.language == "en"
            && self.display.is_valid()
            && label(&self.analyzer.component)
            && self.analyzer.version.as_deref().is_some_and(label)
            && self.analyzer.revision.as_deref().is_none_or(label)
            && label(&self.rules_version)
            && utc(&self.recorded_at)
            && utc(&self.observed_from)
            && utc(&self.observed_until)
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && utc(&self.judged_read_from)
            && utc(&self.judged_read_until)
            && ObservationBounds::new(&self.judged_read_from, &self.judged_read_until).is_some()
            && !self.inputs.is_empty()
            && self.inputs.len() <= MAX_SYNTHESIS_CAPTURES
            && self.inputs.iter().all(|input| input.is_valid() && refs.insert(&input.capture.capture))
            && self.output_coverage.matches_counts(self.counts)
            && self.finding_evaluations.is_valid_for(&self.inputs)
            && self.change_evaluations.len() <= MAX_SYNTHESIS_CAPTURES
            && self.change_evaluations.iter().all(|evaluation| evaluation.is_valid_for(&self.inputs))
            && (self.change_evaluations.is_empty() || self.output_coverage.changes == DerivedOutputCoverage::Evaluated)
            && self.change_evaluations.iter().map(DerivedChangeEvaluation::scope_key).collect::<BTreeSet<_>>().len()
                == self.change_evaluations.len()
            && self.context_issues.len() <= MAX_SYNTHESIS_CAPTURES
            && self.context_issues.iter().map(|issue| *issue as u8).collect::<BTreeSet<_>>().len()
                == self.context_issues.len()
            && self.counts.total().is_some_and(|count| count as usize <= MAX_DERIVED_ROWS)
            && self.left_out.as_ref().is_none_or(DerivedLeftOut::is_valid)
            && self.expected_analysis_id().is_ok_and(|id| id == self.analysis_id)
    }
    pub fn limitations(&self) -> Vec<String> {
        let mut reasons = self.output_coverage.limitations();
        reasons.extend(self.context_issues.iter().map(|issue| issue.explanation()));
        for evaluation in &self.change_evaluations {
            let reason = evaluation.limitation();
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
        reasons.extend(self.left_out.iter().flat_map(DerivedLeftOut::limitations));
        if self.finding_evaluations.omitted_assessments > 0 {
            reasons.push(culprit_model::t!(
                "view.synthesis.context.omitted_evaluations",
                count = self.finding_evaluations.omitted_assessments
            ));
        }
        if self
            .finding_evaluations
            .checks
            .iter()
            .any(|check| matches!(check.status, CheckStatus::Unavailable | CheckStatus::InsufficientEvidence))
        {
            reasons.push(culprit_model::t!("view.synthesis.context.limited_checks"));
        }
        reasons
    }
    /// Structural capture membership only. The verified input/resolver owns exact row ordinal/digest authentication.
    pub fn contains_capture_for(&self, reference: &DiagnosticEvidenceRef) -> bool {
        self.inputs.iter().any(|input| reference.belongs_to(&input.capture))
    }

    pub fn contains_capture(&self, capture: &DiagnosticCaptureRef) -> bool {
        self.inputs.iter().any(|input| input.capture == *capture)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{derived_diagnosis::changes::tests::header, saved_catalog::CatalogFamily};

    /// Every other record of an analysis is read with its description. So a false one would show all of them wrongly.
    #[test]
    fn an_analysis_says_when_it_judged_what_and_what_it_left_out() {
        let valid = |change: fn(&mut DerivedDiagnosisDescription)| {
            let mut description = header(CatalogFamily::Indexes);
            change(&mut description);
            description.analysis_id = description.expected_analysis_id().unwrap();
            description.is_valid()
        };
        assert!(valid(|_| {}));
        assert!(valid(|one| one.left_out = DerivedLeftOut::new(1, 0, [])));
        assert!(!valid(|one| one.left_out = Some(DerivedLeftOut::default())), "it left out nothing");
        assert!(!valid(|one| one.judged_read_from = "at ten".into()));
        assert!(!valid(|one| one.judged_read_until = "at ten".into()));
        assert!(!valid(|one| one.judged_read_from = "2026-10-11T10:00:01Z".into()), "it began after its end");
        let other = DerivedDiagnosisDescription { analysis_id: "a".repeat(64), ..header(CatalogFamily::Indexes) };
        assert!(!other.is_valid(), "the ID of another analysis");
    }
}
