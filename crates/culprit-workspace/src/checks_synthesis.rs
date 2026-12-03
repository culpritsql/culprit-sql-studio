//! Thin Workspace/Collector adapter over pure `culprit_synthesis::ChecksSynthesizer`.
#[cfg(feature = "collector")]
use culprit_collector::synthesis::{SynthesisInput, Synthesizer};
#[cfg(not(test))]
use culprit_core::{ComponentVersion, DerivedContextIssue, DerivedDiagnosis, DerivedDisplayContext, Result, Roster};
#[cfg(test)]
use culprit_core::{telemetry::*, *};
use culprit_evidence::analytical::evidence::EvidenceCapture;
use culprit_evidence::original_projection::OriginalProjection;
use std::sync::Arc;

#[cfg(any(feature = "store-adx", feature = "store-clickhouse", test))]
pub(crate) use culprit_synthesis::checks_synthesis::BUILTIN_RULES_VERSION;
#[cfg(test)]
pub(super) use culprit_synthesis::checks_synthesis::{evaluation, incidents, queries};

pub struct ChecksSynthesizer {
    inner: culprit_synthesis::ChecksSynthesizer,
    roster: Option<Arc<Roster>>,
}

impl ChecksSynthesizer {
    pub fn new(pipeline: Arc<culprit_checks::Pipeline>, rules_version: impl Into<String>) -> Result<Self> {
        Ok(Self { inner: culprit_synthesis::ChecksSynthesizer::new(pipeline, rules_version)?, roster: None })
    }

    pub fn new_in(
        pipeline: Arc<culprit_checks::Pipeline>,
        rules_version: impl Into<String>,
        roster: Arc<Roster>,
    ) -> Result<Self> {
        Ok(Self { inner: culprit_synthesis::ChecksSynthesizer::new(pipeline, rules_version)?, roster: Some(roster) })
    }

    pub fn synthesize_captures(
        &self,
        primary: &EvidenceCapture,
        context: &[&EvidenceCapture],
        recorded_at: &str,
        display: &DerivedDisplayContext,
    ) -> Result<DerivedDiagnosis> {
        match &self.roster {
            Some(roster) => self.inner.synthesize_captures_in(primary, context, recorded_at, display, roster),
            None => self.inner.synthesize_captures(primary, context, recorded_at, display),
        }
    }

    pub fn analyze_originals(
        &self,
        originals: &[&dyn OriginalProjection],
        recorded_at: &str,
        display: &DerivedDisplayContext,
        context_issues: Vec<DerivedContextIssue>,
    ) -> Result<DerivedDiagnosis> {
        match &self.roster {
            Some(roster) => self.inner.analyze_originals_in(originals, recorded_at, display, context_issues, roster),
            None => self.inner.analyze_originals(originals, recorded_at, display, context_issues),
        }
    }

    pub fn analyzer(&self) -> ComponentVersion {
        self.inner.analyzer()
    }

    pub fn rules_version(&self) -> &str {
        self.inner.rules_version()
    }

    #[cfg(test)]
    pub(super) fn pipeline(&self) -> &Arc<culprit_checks::Pipeline> {
        self.inner.pipeline()
    }
}

#[cfg(feature = "collector")]
impl Synthesizer for ChecksSynthesizer {
    fn analyzer(&self) -> ComponentVersion {
        self.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<DerivedDiagnosis> {
        let originals = input.captures().map(|capture| capture.verified_original()).collect::<Result<Vec<_>>>()?;
        let borrowed = originals.iter().map(|original| original as &dyn OriginalProjection).collect::<Vec<_>>();
        self.analyze_originals(&borrowed, input.recorded_at(), input.display(), input.derived_context_issues())
    }
}

#[cfg(test)]
mod explanations {
    pub use super::ChecksSynthesizer;
    pub use culprit_core::{LocalCaptureAnalysisKind as Kind, telemetry::*, *};
    pub use culprit_evidence::original_projection::OriginalProjection;
    pub use culprit_synthesis::checks_synthesis::explanations::*;
    pub use std::sync::Arc;
    mod context_tests;
}

#[cfg(test)]
mod catalog_tests;
#[cfg(test)]
mod causal_tests;
#[cfg(test)]
mod job_execution_tests;
#[cfg(test)]
mod metadata_queue_tests;
#[cfg(test)]
mod operational_tests;
#[cfg(test)]
mod settings_tests;
#[cfg(test)]
mod statement_counter_tests;
#[cfg(test)]
mod test_support;
#[cfg(all(test, feature = "collector"))]
mod tests;
#[cfg(test)]
mod warehouse_tests;
