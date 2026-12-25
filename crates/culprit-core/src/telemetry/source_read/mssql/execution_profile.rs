//! One shared current-execution acquisition can answer parallel-worker questions and later TVP interpretation.
//! It never turns a newly observed cache into the historical victim's plan or claims complete profiling.
use super::{CurrentExecutionPrerequisite, MssqlPrerequisite};
use crate::facts::native_fact;
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use crate::telemetry::{SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion};
use culprit_model::error::Result;
use culprit_mssql::source_read::execution_profile::CurrentExecutionProfileAnswer;
use culprit_mssql_portable::capture::MssqlQuestion;

impl SourceReadResponse<'_> {
    pub(super) fn current_execution_profile(self, focus: &SourceReadFocus) -> Result<CurrentExecutionProfileAnswer> {
        let proof = focus.execution_prerequisite().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let (reference, point) =
            self.single_fact(|body| native_fact!(body, Mssql(MssqlFact::MssqlCurrentExecutionProfile)))?;
        CurrentExecutionProfileAnswer::from_point(self.receipts, proof, reference, point)
    }
}

impl SourceReadFocus {
    pub fn execution_prerequisite(&self) -> Option<&CurrentExecutionPrerequisite> {
        match (&self.prerequisite, self.question) {
            (
                SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentExecutionRequest(proof)),
                SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
            ) => Some(proof),
            _ => None,
        }
    }
}
