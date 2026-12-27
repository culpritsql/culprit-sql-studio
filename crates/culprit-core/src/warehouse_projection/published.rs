//! Bind retained native findings and publisher output to the portable archive reader.
use crate::{DerivedChange, DerivedFinding, WindowPublishedAnalysis, WindowPublishedChange, WindowPublishedFinding};
use culprit_evidence::analytical::ranked_answers::{Basis, Reading};
use culprit_evidence::reader_contract::archive::{AnalysisContext, PublishedAnswers, WindowArtifactChoice};
use culprit_model::{EngineId, Result, UtcInstant, error_detail::DeliveryProblem};
use culprit_protocol::{
    DiagnosticCaptureRef, PublishedResourceWindow, WindowNativeClock, WindowPublishedRules, WindowRowPlacement,
    derived_diagnosis::DerivedDiagnosisDescription,
};

impl PublishedAnswers for WindowPublishedAnalysis {
    type Finding = DerivedFinding;
    type Change = DerivedChange;
    fn from_original(
        context: AnalysisContext,
        owner: EngineId,
        findings: Vec<(&Self::Finding, WindowRowPlacement)>,
        changes: Vec<(&Self::Change, WindowRowPlacement)>,
        read_complete: bool,
    ) -> Self {
        use crate::retained_synthesis::{ChecksSynthesizer, checks_synthesis::BUILTIN_RULES_VERSION};
        let rules = if ChecksSynthesizer::builtin_rules().made(&context.description) {
            WindowPublishedRules::MatchesCurrentBuiltin
        } else {
            WindowPublishedRules::OtherRules { expected: BUILTIN_RULES_VERSION.into() }
        };
        Self {
            conclusive_checks: {
                let DerivedDiagnosisDescription { finding_evaluations, left_out, .. } = &context.description;
                finding_evaluations.conclusive_checks(left_out.as_ref()).into_iter().collect()
            },
            copies: vec![context.capture.clone()],
            context,
            limitations: vec![],
            native_clock: WindowNativeClock::Unknown,
            native_window_qualified: false,
            rules,
            findings: findings
                .into_iter()
                .map(|(finding, placement)| WindowPublishedFinding {
                    engine: owner.clone(),
                    finding: finding.clone(),
                    placement,
                })
                .collect(),
            changes: changes
                .into_iter()
                .map(|(change, placement)| WindowPublishedChange { change: change.clone(), placement })
                .collect(),
            read_complete,
        }
    }

    fn description(&self) -> &DerivedDiagnosisDescription {
        &self.context.description
    }
    fn copies(&self) -> &[DiagnosticCaptureRef] {
        &self.copies
    }
    fn add_copy(&mut self, copy: DiagnosticCaptureRef) {
        self.copies.push(copy);
    }
    fn native_clock(&self) -> &WindowNativeClock {
        &self.native_clock
    }
    fn set_clock(&mut self, clock: WindowNativeClock, window: &PublishedResourceWindow) -> Result<()> {
        self.native_window_qualified = self.read_complete && clock.overlaps(window)? == Some(true);
        self.native_clock = clock;
        Ok(())
    }
    fn findings_mut(&mut self) -> impl Iterator<Item = (&Self::Finding, &mut WindowRowPlacement)> {
        self.findings.iter_mut().map(|row| (&row.finding, &mut row.placement))
    }
    fn readings(&self) -> Result<Vec<Reading>> {
        let DerivedDiagnosisDescription { analysis_id, observed_from, observed_until, .. } = &self.context.description;
        let instant = |at: &str| UtcInstant::parse(at).map_err(|_| DeliveryProblem::Integrity.error());
        let seen = [instant(observed_from)?, instant(observed_until)?];
        let readings = self.findings.iter();
        Ok(readings
            .map(|row| Reading {
                basis: Basis::Check(row.finding.finding.check.as_str().into()),
                answer: row.finding.ranked(analysis_id, seen.clone()),
            })
            .collect())
    }
    fn artifacts<'a>(&'a self, choices: &mut Vec<WindowArtifactChoice<'a>>) {
        for row in &self.findings {
            let finding = &row.finding;
            let of_case = WindowArtifactChoice::of_case(&finding.finding.title, &finding.case);
            if !of_case.is_empty() {
                choices.extend(of_case);
            } else if !finding.inputs.is_empty() {
                choices.push(WindowArtifactChoice {
                    title: &finding.finding.title,
                    references: finding.inputs.iter().collect(),
                    sql_sha256: None,
                });
            }
        }
        for row in &self.changes {
            if !row.change.inputs.is_empty() {
                choices.push(WindowArtifactChoice {
                    title: row.change.change.title.text(),
                    references: row.change.inputs.iter().collect(),
                    sql_sha256: None,
                });
            }
        }
    }
}
