use super::*;

impl DiagnosticEpisode {
    /// Prefer transient current evidence when its actual selected route passes the existing admission owner.
    /// Unsupported/unqualified routes still fall through; this ordering grants no native work or new budget.
    pub fn source_read_admission_order(&self) -> Vec<&SourceReadStage> {
        let mut stages = self
            .source_reads
            .iter()
            .filter(|stage| stage.needs_admission() && self.owes_source_read(stage))
            .collect::<Vec<_>>();
        mssql::order_execution_questions(&mut stages);
        stages
    }
}

/// The answered question and original row that supply an independently verified reusable context.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct SourceReadContextReuse<'a> {
    pub question: SourceReadQuestion,
    pub reference: &'a DiagnosticEvidenceRef,
}
