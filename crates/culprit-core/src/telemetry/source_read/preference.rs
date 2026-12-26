use super::{DiagnosticEvidenceRef, Serialize, SourceReadFocus, SourceReadQuestion, SourceReadStage, SourceReadStages};
use crate::telemetry::DiagnosticEpisode;

impl DiagnosticEpisode {
    /// Prefer transient current evidence when its actual selected route passes the existing admission owner.
    /// Unsupported/unqualified routes still fall through; this ordering grants no native work or new budget.
    pub fn source_read_admission_order(&self) -> Vec<&SourceReadStage> {
        SourceReadStages::admission_order(self)
    }

    /// The answer of another question that already shows what this one would read, while nobody has asked this one yet.
    /// Both keep their own state. The row is evidence to authenticate, never the result of this question.
    pub fn source_read_context_reuse(&self, focus: &SourceReadFocus) -> Option<SourceReadContextReuse<'_>> {
        if !self.source_reads.get_focus(focus)?.needs_admission() {
            return None;
        }
        let found = self.source_reads.answers().find_map(|(asked, answer)| {
            let reference = answer.input_for(&focus.prerequisite, &focus.basis)?;
            Some(SourceReadContextReuse { question: asked.question, reference })
        });
        found.filter(|_| self.is_valid())
    }
}

/// The answered question and original row that supply an independently verified reusable context.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct SourceReadContextReuse<'a> {
    pub question: SourceReadQuestion,
    pub reference: &'a DiagnosticEvidenceRef,
}
