//! Bind the portable retained-analysis entry to the workspace’s concrete evidence and report adapter.
#[cfg(feature = "collector")]
use culprit_collector_host::synthesis::{SynthesisInput, Synthesizer};
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
#[cfg(not(test))]
use culprit_core::{ComponentVersion, DerivedContextIssue, DerivedDiagnosis, DerivedDisplayContext, Result, Roster};
#[cfg(test)]
use culprit_core::{telemetry::*, *};
use culprit_evidence::original_projection::OriginalProjection;
use culprit_synthesis::checks_synthesis::{self as synthesis, SynthesisRequest};
use std::sync::Arc;

#[cfg(any(feature = "store-adx", feature = "store-clickhouse", test))]
pub(crate) use culprit_core::retained_synthesis::checks_synthesis::BUILTIN_RULES_VERSION;
#[cfg(test)]
pub(super) use culprit_core::retained_synthesis::checks_synthesis::{evaluation, incidents, queries};

pub struct ChecksSynthesizer {
    inner: culprit_core::retained_synthesis::ChecksSynthesizer,
    roster: Arc<Roster>,
}

impl ChecksSynthesizer {
    pub fn new_in(
        pipeline: Arc<culprit_core::analysis::Pipeline>,
        rules_version: impl Into<String>,
        roster: Arc<Roster>,
    ) -> Result<Self> {
        let mut meaning =
            culprit_core::retained_synthesis::collected_evidence::native_operations::NativeMeaning::default();
        culprit_core::retained_synthesis::collected_evidence::native_operations::register_declared(
            &mut meaning,
            roster.clone(),
        )?;
        let inner = culprit_core::retained_synthesis::ChecksSynthesizer::new(pipeline.clone(), rules_version)?
            .with_native_meaning(meaning)
            .with_report_builder(pipeline);
        Ok(Self { inner, roster })
    }

    /// Install the host's lower pipeline and the meaning for its registered captures.
    pub fn with_registered_meaning(
        mut self,
        meaning: culprit_core::retained_synthesis::collected_evidence::native_operations::NativeMeaning,
        report_builder: Arc<dyn culprit_core::retained_synthesis::report_parts::ReportPartsBuilder>,
    ) -> Self {
        self.inner = self.inner.with_native_meaning(meaning).with_report_builder(report_builder);
        self
    }

    pub fn synthesize_captures(
        &self,
        primary: &EvidenceCapture,
        context: &[&EvidenceCapture],
        recorded_at: &str,
        display: &DerivedDisplayContext,
    ) -> Result<DerivedDiagnosis> {
        synthesis::synthesize_captures_in(primary, context, EvidenceCapture::verified_original, |originals| {
            let borrowed = originals
                .iter()
                .map(|original| original as &dyn OriginalProjection<NativeProjection>)
                .collect::<Vec<_>>();
            self.analyze_originals(&borrowed, recorded_at, display, Vec::new())
        })
    }

    pub fn analyze_originals(
        &self,
        originals: &[&dyn OriginalProjection<NativeProjection>],
        recorded_at: &str,
        display: &DerivedDisplayContext,
        context_issues: Vec<DerivedContextIssue>,
    ) -> Result<DerivedDiagnosis> {
        synthesis::analyze_originals_in(
            &self.inner,
            SynthesisRequest { originals, recorded_at, display, context_issues, roster: &self.roster },
        )
    }

    pub fn analyzer(&self) -> ComponentVersion {
        self.inner.analyzer()
    }

    pub fn rules_version(&self) -> &str {
        self.inner.rules_version()
    }

    #[cfg(test)]
    pub(super) fn pipeline(&self) -> &Arc<culprit_core::analysis::Pipeline> {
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
        let borrowed =
            originals.iter().map(|original| original as &dyn OriginalProjection<NativeProjection>).collect::<Vec<_>>();
        self.analyze_originals(&borrowed, input.recorded_at(), input.display(), input.derived_context_issues())
    }
}

#[cfg(test)]
mod explanations {
    pub use super::ChecksSynthesizer;
    pub use culprit_core::retained_synthesis::checks_synthesis::explanations::*;
    pub use culprit_core::{LocalCaptureAnalysisKind as Kind, telemetry::*, *};
    pub use culprit_evidence::original_projection::OriginalProjection;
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
