//! Pure diagnosis consumes authenticated, retained observations after native collection has settled.
//! The host supplies its existing analysis engine; this boundary exposes no provider or credentials.

use crate::collector::{answers::NewAnswer, outbox::CompletedCaptureBudget};
use culprit_core::{retained_synthesis::EarlierAnswers, telemetry::*};
use culprit_evidence::original_projection::references::RefusedOriginal;
use culprit_model::ComponentVersion;
use culprit_model::Result;
use culprit_model::locate_error;
use culprit_model::{
    derived_diagnosis::DerivedDisplayContext, error_detail::DeliveryProblem, ledger::EarlierPages, time::canonical_time,
};
use culprit_protocol::{
    AnalyzedHour, DiagnosticCaptureRef, MAX_SYNTHESIS_CAPTURES as MAX_DERIVED_CAPTURES, RefusedEvidence,
    blocking::SeenWaits,
};
mod automatic;
mod context;
pub(crate) mod store;
mod validation;
pub use automatic::*;
pub use context::*;
pub use store::capture::SynthesisCapture;

/// Implementations reuse the host's pure checks and plan analysis. They cannot acquire a source through this API.
pub trait Synthesizer: Send + Sync {
    fn analyzer(&self) -> ComponentVersion;
    fn rules_version(&self) -> &str;
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis>;
}

pub struct Synthesis {
    pub diagnosis: DerivedDiagnosis,
    /// For later captures. Empty if the original is neither a closed interval of recorded statements nor says how much of
    /// a limit was used.
    pub hours: Vec<AnalyzedHour>,
    pub refused: Vec<RefusedEvidence>,
    /// Captures of the input that the analysis had to go without.
    pub unusable: Vec<RefusedOriginal>,
}

/// Of an original that says nothing about an hour.
impl From<DerivedDiagnosis> for Synthesis {
    fn from(diagnosis: DerivedDiagnosis) -> Self {
        Self { diagnosis, hours: Vec::new(), refused: Vec::new(), unusable: Vec::new() }
    }
}

/// Context keeps each original's own scope and clock. Its presence alone establishes no causal relationship.
pub struct SynthesisInput {
    primary: SynthesisCapture,
    context: Vec<SynthesisCapture>,
    recorded_at: String,
    display: DerivedDisplayContext,
    context_issues: Vec<SynthesisContextIssue>,
    refused: Vec<RefusedOriginal>,
    earlier_hours: EarlierPages,
    earlier_answers: EarlierAnswers,
    seen_waits: Vec<SeenWaits>,
}

/// What later analyses can need of this one after its originals are gone.
pub(crate) struct Kept {
    pub hours: Vec<AnalyzedHour>,
    pub answers: Vec<NewAnswer>,
    pub recorded_at: String,
}

/// A finished analysis.
pub(crate) struct Synthesized {
    pub output: DiagnosticCaptureRef,
    pub kept: Kept,
    pub refused: Vec<RefusedEvidence>,
    pub refused_captures: Vec<RefusedCapture>,
}

impl Kept {
    /// What would be missing if it couldn't be saved.
    pub(crate) fn lost(&self) -> Option<LostMemory> {
        match (self.answers.is_empty(), self.hours.is_empty()) {
            (false, _) => Some(LostMemory::IncidentAnswers),
            (true, false) => Some(LostMemory::Hours),
            (true, true) => None,
        }
    }
}

impl SynthesisInput {
    pub(crate) fn new(primary: SynthesisCapture, context: Vec<SynthesisCapture>, recorded_at: String) -> Result<Self> {
        Self::new_with_context_issues(primary, context, recorded_at, vec![])
    }
    pub(crate) fn new_with_context_issues(
        primary: SynthesisCapture,
        context: Vec<SynthesisCapture>,
        recorded_at: String,
        context_issues: Vec<SynthesisContextIssue>,
    ) -> Result<Self> {
        if context_issues.len() > MAX_SYNTHESIS_CONTEXT_ISSUES {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let display = DerivedDisplayContext {
            connection_alias: primary.connection().into(),
            environment: None,
            database_name: None,
        };
        let input = Self {
            primary,
            context,
            recorded_at: canonical_time(&recorded_at)?,
            display,
            context_issues,
            refused: Vec::new(),
            earlier_hours: EarlierPages::default(),
            earlier_answers: EarlierAnswers::default(),
            seen_waits: Vec::new(),
        };
        validate_capture_references(&input.captures().map(SynthesisCapture::original).collect::<Vec<_>>())?;
        Ok(input)
    }
    pub(crate) fn with_refused(self, refused: Vec<RefusedOriginal>) -> Self {
        Self { refused, ..self }
    }
    /// What stays of it when an analysis has found that it can't use some of the captures beside the primary.
    pub(crate) fn without(mut self, unusable: Vec<RefusedOriginal>) -> Result<Self> {
        for refused in unusable {
            let at = self.context.iter().position(|capture| *capture.original() == refused.capture);
            self.context.remove(at.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?);
            self.refused.push(refused);
        }
        Ok(self)
    }
    /// What the primary refers to, or what would have explained it, and that can't be used. None of it is in the context.
    pub fn refused(&self) -> &[RefusedOriginal] {
        &self.refused
    }
    pub(crate) fn with_earlier_hours(self, earlier_hours: EarlierPages) -> Self {
        Self { earlier_hours, ..self }
    }
    /// What the collector read of the hours before the primary, and of its own hour.
    pub fn earlier_hours(&self) -> &EarlierPages {
        &self.earlier_hours
    }
    pub(crate) fn with_earlier_answers(self, earlier_answers: EarlierAnswers) -> Self {
        Self { earlier_answers, ..self }
    }
    /// The last answers that the collector saved about the incidents of the primary.
    pub fn earlier_answers(&self) -> &EarlierAnswers {
        &self.earlier_answers
    }
    pub(crate) fn with_seen_waits(self, seen_waits: Vec<SeenWaits>) -> Self {
        Self { seen_waits, ..self }
    }
    /// The short waits that the polls of the primary's hours saw.
    pub fn seen_waits(&self) -> &[SeenWaits] {
        &self.seen_waits
    }
    pub fn context_issues(&self) -> &[SynthesisContextIssue] {
        &self.context_issues
    }
    pub fn derived_context_issues(&self) -> Vec<culprit_model::derived_diagnosis::DerivedContextIssue> {
        let mut issues = Vec::new();
        for issue in self.context_issues.iter().map(SynthesisContextIssue::derived_issue) {
            if !issues.contains(&issue) {
                issues.push(issue);
            }
        }
        issues
    }
    pub fn primary(&self) -> &SynthesisCapture {
        &self.primary
    }
    pub fn context(&self) -> &[SynthesisCapture] {
        &self.context
    }
    pub fn recorded_at(&self) -> &str {
        &self.recorded_at
    }
    pub fn display(&self) -> &DerivedDisplayContext {
        &self.display
    }
    pub fn captures(&self) -> impl Iterator<Item = &SynthesisCapture> + Clone {
        std::iter::once(&self.primary).chain(&self.context)
    }
}

/// One cumulative local allowance covers original verification and analysis; it never widens a native budget.
pub struct SynthesisRequest {
    pub primary: DiagnosticCaptureRef,
    pub context: Vec<DiagnosticCaptureRef>,
    pub budget: CompletedCaptureBudget,
}

impl SynthesisRequest {
    pub fn validate(&self) -> Result<()> {
        self.budget.validate()?;
        validate_capture_references(&std::iter::once(&self.primary).chain(&self.context).collect::<Vec<_>>())
    }
}

fn validate_capture_references(captures: &[&DiagnosticCaptureRef]) -> Result<()> {
    if captures.is_empty() || captures.len() > MAX_DERIVED_CAPTURES {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    for (position, capture) in captures.iter().enumerate() {
        if !capture.is_valid() {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        if captures[..position].iter().any(|before| before.capture == capture.capture) {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
    }
    Ok(())
}
