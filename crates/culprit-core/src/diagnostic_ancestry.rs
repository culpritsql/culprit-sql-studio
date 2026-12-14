//! Bind each native diagnostic input to the records it references. The protocol assigns roles.
use crate::telemetry::{
    DiagnosticEpisode, DiagnosticInvestigationIntent, DiagnosticReport, DiagnosticSignal, DiagnosticSourceKind,
    MAX_DIAGNOSTIC_INPUTS, SourceReadAnswer, SourceReadFocus,
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    diagnostic_revision::{DiagnosticReferences, HistoryOf, RevisionEpisode},
};

impl DiagnosticReferences for DiagnosticSignal {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        Self::references(self)
    }
}

impl DiagnosticReferences for DiagnosticReport {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        Self::references(self)
    }
}

impl DiagnosticReferences for SourceReadFocus {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        Self::references(self)
    }
}

impl DiagnosticReferences for SourceReadAnswer {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        Self::references(self)
    }
}

impl DiagnosticReferences for DiagnosticInvestigationIntent {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.focus.references()
    }
}

impl RevisionEpisode for DiagnosticEpisode {
    type Intent = DiagnosticInvestigationIntent;
    type Source = DiagnosticSourceKind;
    type Signal = DiagnosticSignal;
    type Report = DiagnosticReport;
    type Focus = SourceReadFocus;
    type Answer = SourceReadAnswer;
    const MAX_INPUTS: usize = MAX_DIAGNOSTIC_INPUTS;

    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }

    fn history(&self) -> &HistoryOf<Self> {
        &self.0
    }

    fn history_mut(&mut self) -> &mut HistoryOf<Self> {
        &mut self.0
    }

    fn accepts_read_transition(&self, next: &Self) -> bool {
        self.accepts_source_read_transition(next)
    }

    fn has_reusable_context(&self, focus: &SourceReadFocus) -> bool {
        self.source_read_context_reuse(focus).is_some()
    }
}
