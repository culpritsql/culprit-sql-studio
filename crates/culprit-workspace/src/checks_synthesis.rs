//! Bind the portable retained-analysis entry to the workspace’s concrete evidence and report adapter.
use culprit_core::DerivedDiagnosis;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_core::machines_read_at;
use culprit_core::retained_synthesis::{EarlierAnalyses, checks_synthesis::NativeReplay};
use culprit_core::telemetry::TelemetryRecord;
#[cfg(test)]
use culprit_core::{telemetry::*, *};
use culprit_evidence::original_projection::references::{RefusedOriginal, from_capture};
use culprit_model::{
    ComponentVersion, Roster,
    derived_diagnosis::{DerivedContextIssue, DerivedDisplayContext},
    error::Result,
};
#[cfg(feature = "collector")]
use culprit_native_collector::collector::synthesis::{Synthesis, SynthesisCapture, SynthesisInput, Synthesizer};
use culprit_synthesis::checks_synthesis as synthesis;
use std::sync::Arc;

#[cfg(test)]
pub(super) use culprit_core::retained_synthesis::checks_synthesis::queries;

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
        let inner = culprit_core::retained_synthesis::ChecksSynthesizer::new(pipeline, rules_version)?;
        Ok(Self { inner, roster })
    }

    pub fn synthesize_captures(
        &self,
        primary: &EvidenceCapture,
        context: &[&EvidenceCapture],
        recorded_at: &str,
        display: &DerivedDisplayContext,
    ) -> Result<DerivedDiagnosis> {
        let refuse = |capture: &EvidenceCapture, why| {
            let machines_at = machines_read_at(capture.source());
            Ok(RefusedOriginal { capture: from_capture(capture)?, why, is_intact: true, machines_at })
        };
        let analyze = |originals: &[&NativeProjection<'_>], refused: &[RefusedOriginal]| {
            let request = self.request(originals, recorded_at, display, Vec::new());
            let request = synthesis::SynthesisRequest { refused, ..request };
            self.replay_request(request, EarlierAnalyses::default()).map(|replayed| replayed.diagnosis)
        };
        let verify = EvidenceCapture::verified_original;
        synthesis::replay_captures_in(primary, context, &[], verify, refuse, analyze).map(|replay| replay.reply)
    }

    pub fn analyze_originals(
        &self,
        originals: &[&NativeProjection<'_>],
        recorded_at: &str,
        display: &DerivedDisplayContext,
        context_issues: Vec<DerivedContextIssue>,
    ) -> Result<DerivedDiagnosis> {
        self.replay(originals, recorded_at, display, context_issues, EarlierAnalyses::default())
            .map(|replayed| replayed.diagnosis)
    }

    fn replay<'a>(
        &'a self,
        originals: &'a [&'a NativeProjection<'a>],
        recorded_at: &'a str,
        display: &'a DerivedDisplayContext,
        context_issues: Vec<DerivedContextIssue>,
        earlier: EarlierAnalyses<'a>,
    ) -> Result<synthesis::Replayed<NativeReplay<'a>>> {
        self.replay_request(self.request(originals, recorded_at, display, context_issues), earlier)
    }

    fn request<'a>(
        &'a self,
        originals: &'a [&'a NativeProjection<'a>],
        recorded_at: &'a str,
        display: &'a DerivedDisplayContext,
        context_issues: Vec<DerivedContextIssue>,
    ) -> synthesis::SynthesisRequest<'a, TelemetryRecord> {
        synthesis::SynthesisRequest {
            originals,
            refused: &[],
            recorded_at,
            display,
            context_issues,
            roster: &self.roster,
            analyzer: self.analyzer(),
            rules_version: self.rules_version(),
        }
    }

    fn replay_request<'a>(
        &'a self,
        request: synthesis::SynthesisRequest<'a, TelemetryRecord>,
        earlier: EarlierAnalyses<'a>,
    ) -> Result<synthesis::Replayed<NativeReplay<'a>>> {
        synthesis::analyze_originals_in(request, |selection, roster| self.inner.prepare(selection, roster, earlier))
    }

    pub fn analyzer(&self) -> ComponentVersion {
        self.inner.analyzer()
    }

    pub fn rules_version(&self) -> &str {
        self.inner.rules_version()
    }

    #[cfg(all(test, feature = "collector"))]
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
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        let context = input.context().iter().collect::<Vec<_>>();
        let earlier = EarlierAnalyses {
            hours: Some(input.earlier_hours()),
            answers: Some(input.earlier_answers()),
            polls: input.seen_waits(),
        };
        let synthesis::Replay { reply, unusable } = synthesis::replay_captures_in(
            input.primary(),
            &context,
            input.refused(),
            SynthesisCapture::verified_original,
            |capture, why| Ok(capture.refused(why)),
            |originals: &[&NativeProjection<'_>], refused| {
                let issues = input.derived_context_issues();
                let request = self.request(originals, input.recorded_at(), input.display(), issues);
                let request = synthesis::SynthesisRequest { refused, ..request };
                let synthesis::Replayed { diagnosis, hours, refused } = self.replay_request(request, earlier)?;
                Ok(Synthesis { diagnosis, hours, refused, unusable: Vec::new() })
            },
        )?;
        Ok(Synthesis { unusable, ..reply })
    }
}

#[cfg(test)]
mod explanations {
    pub use super::ChecksSynthesizer;
    pub use culprit_core::retained_synthesis::checks_synthesis::explanations::*;
    pub use culprit_core::{LocalCaptureAnalysisKind as Kind, telemetry::*, *};
    pub use std::sync::Arc;
    mod context_tests;
}

#[cfg(test)]
pub(crate) mod case_reading;
#[cfg(test)]
mod catalog_tests;
#[cfg(test)]
mod causal_tests;
#[cfg(test)]
mod evaluation_tests;
#[cfg(test)]
mod job_execution_tests;
#[cfg(test)]
mod metadata_queue_tests;
#[cfg(test)]
mod operational_tests;
#[cfg(all(test, feature = "collector"))]
mod published_reports;
#[cfg(test)]
mod repeated_deadlock_tests;
#[cfg(test)]
mod repeated_wait_tests;
#[cfg(test)]
mod sampled_share_tests;
#[cfg(test)]
mod saved_mysql_tests;
#[cfg(test)]
mod saved_source_tests;
#[cfg(test)]
mod saved_storage_tests;
#[cfg(test)]
mod settings_tests;
#[cfg(test)]
mod stated_use_tests;
#[cfg(test)]
mod statement_counter_tests;
#[cfg(test)]
mod test_support;
#[cfg(all(test, feature = "collector"))]
mod tests;
#[cfg(test)]
mod warehouse_tests;
#[cfg(all(test, feature = "collector", feature = "yugabyte"))]
mod yugabyte_statement_tests;
