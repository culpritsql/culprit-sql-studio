//! One shared current-execution acquisition can answer parallel-worker questions and later TVP interpretation.
//! It never turns a newly observed cache into the historical victim's plan or claims complete profiling.
use super::{CurrentExecutionPrerequisite, MssqlPrerequisite};
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, ExportedRecord, SourceReadFocus, SourceReadPrerequisite,
    SourceReadQuestion, execution_profile_fits_source,
};
use culprit_model::error::Result;
use culprit_mssql::source_read::execution_profile::CurrentExecutionProfileAnswer;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

impl SourceReadFocus {
    pub fn current_execution_profile_answer(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<CurrentExecutionProfileAnswer> {
        let proof = self.execution_prerequisite().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let result = self.snapshot_result(
            SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
            original_source,
            original,
            source,
            capture,
            rows,
        )?;
        let (reference, observation) = result.single_point()?;
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlCurrentExecutionProfile(point),
        )) = &observation.body
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if !execution_profile_fits_source(point, source) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        CurrentExecutionProfileAnswer::from_point(result.receipts, proof, reference, point)
    }

    pub(super) fn execution_prerequisite(&self) -> Option<&CurrentExecutionPrerequisite> {
        match (&self.prerequisite, self.question) {
            (
                SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentExecutionRequest(proof)),
                SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
            ) => Some(proof),
            _ => None,
        }
    }

    pub fn execution_profile_observed_until(&self) -> Option<&str> {
        Some(&self.execution_prerequisite()?.observed_until)
    }

    pub fn execution_profile_request(&self) -> Option<&ActivityRequestFocus> {
        Some(&self.execution_prerequisite()?.request)
    }
}
