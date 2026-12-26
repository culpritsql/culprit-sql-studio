use super::SourceReadPrerequisite;
use culprit_protocol::DiagnosticEvidenceRef;

mod answers;
mod followups;
mod preference;

pub type CurrentExecutionPrerequisite =
    culprit_mssql::source_read::prerequisite::CurrentExecutionPrerequisite<crate::telemetry::ActivityObservation>;
pub type MssqlPrerequisite =
    culprit_mssql::source_read::prerequisite::MssqlPrerequisite<crate::telemetry::ActivityObservation>;

impl SourceReadPrerequisite {
    pub fn compilation_admission(&self) -> Option<&DiagnosticEvidenceRef> {
        if let Self::Mssql(proof) = self { proof.compilation_admission() } else { None }
    }
}
