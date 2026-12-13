//! One shared current-execution acquisition can answer parallel-worker questions and later TVP interpretation.
//! It never turns a newly observed cache into the historical victim's plan or claims complete profiling.
use super::MssqlPrerequisite;
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, CurrentRequestWorkProfile, ExportedRecord, SourceReadFocus,
    SourceReadPrerequisite, SourceReadQuestion, execution_profile_fits_source,
};
use culprit_model::ObservationBounds;
use culprit_model::error::Result;
use culprit_mssql::request_work::execution_profile::{CurrentExecutionProfileEvidence, MssqlParallelExchangeWait};
use culprit_mssql::source_read::{current_work::valid_work_receipt, execution_profile::CurrentExecutionProfileAnswer};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct CurrentExecutionPrerequisite {
    pub observation: Box<DiagnosticEvidenceRef>,
    pub request: Box<ActivityRequestFocus>,
    pub observed_until: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub exchange_wait: Option<MssqlParallelExchangeWait>,
}

impl CurrentExecutionPrerequisite {
    pub(super) fn exchange(request: &ActivityRequestFocus) -> Option<MssqlParallelExchangeWait> {
        request
            .original
            .wait
            .as_ref()
            .and_then(|wait| wait.native_type.as_deref())
            .and_then(MssqlParallelExchangeWait::from_native)
    }

    pub(in crate::telemetry::source_read) fn is_valid(&self) -> bool {
        let Self { observation, request, observed_until, exchange_wait } = self;
        valid_work_receipt(observation)
            && request.is_valid()
            && CurrentRequestWorkProfile::MssqlRequest.accepts_focus(request)
            && request.database_writable.is_some()
            && request.partition.native_epoch().is_some()
            && Self::exchange(request) == *exchange_wait
            && ObservationBounds::new(&request.original_observed_at, observed_until).is_some()
    }
}

impl SourceReadFocus {
    pub fn current_execution_profile_answer(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<CurrentExecutionProfileAnswer> {
        let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentExecutionRequest(
            CurrentExecutionPrerequisite { observation: work, request, observed_until, .. },
        )) = &self.prerequisite
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let result = self.snapshot_result(
            SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
            original_source,
            original,
            source,
            capture,
        )?;
        let [(reference, row)] = rows else { return Err(culprit_model::locate_error!(invalid())) };
        let crate::Observation {
            body:
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlCurrentExecutionProfile(point),
                )),
            ..
        } = result.point(reference, row)?
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if !execution_profile_fits_source(point, source)
            || point.focus.as_ref() != request.as_ref()
            || result.snapshot.records != 1
            || capture.capture == work.capture
            || reference.row_ordinal != 0
            || ObservationBounds::new(observed_until, &result.context.observed_from).is_none()
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let answer = CurrentExecutionProfileAnswer {
            basis: self.basis.as_ref().clone(),
            basis_context: self.original_context(original_source)?,
            current_work: work.as_ref().clone(),
            prerequisite_observed_until: observed_until.clone(),
            result: capture.clone(),
            result_context: result.context.clone(),
            observation: (*reference).clone(),
            observed_at: point.observed_at.clone(),
            checked_until: point.checked_until.clone(),
            binding: point.binding,
            membership: point.membership,
            source_state: result.snapshot.coverage_state()?,
            evidence: CurrentExecutionProfileEvidence::from_point(point)?,
            profiles: point.profiles.availability(),
        };
        if !answer.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(answer)
    }

    pub(in crate::telemetry::source_read) fn matches_current_execution_profile_answer(
        &self,
        answer: &CurrentExecutionProfileAnswer,
    ) -> bool {
        let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentExecutionRequest(proof)) =
            &self.prerequisite
        else {
            return false;
        };
        proof.observation.as_ref() == &answer.current_work
            && proof.observed_until == answer.prerequisite_observed_until
            && answer.matches_request(proof.request.as_ref())
    }
}
impl SourceReadFocus {
    pub fn execution_profile_observed_until(&self) -> Option<&str> {
        match (&self.prerequisite, self.question) {
            (
                SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentExecutionRequest(
                    CurrentExecutionPrerequisite { observed_until, .. },
                )),
                SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
            ) => Some(observed_until),
            _ => None,
        }
    }
    pub fn execution_profile_request(&self) -> Option<&ActivityRequestFocus> {
        match (&self.prerequisite, self.question) {
            (
                SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentExecutionRequest(
                    CurrentExecutionPrerequisite { request, .. },
                )),
                SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
            ) => Some(request),
            _ => None,
        }
    }
}
