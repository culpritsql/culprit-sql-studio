//! Reconstruct one bounded question from retained native evidence, independently of episode lifecycle.
use super::{
    ActivityObservation, ActivityRequestFocus, ActivityScopeBasis, ActivityWaitFocus, CollectionDescription,
    CollectionStop, DiagnosticEvidenceRef, DiagnosticFocus, ObservationBounds, Result,
};
use crate::telemetry::{DiagnosticActivityRow, DiagnosticEpisode, DiagnosticScope, DiagnosticSignal};
use crate::telemetry::{ExportedRecord, TelemetryRecord};
use culprit_model::error::Error;
use culprit_protocol::collector_fleet::MissingIdentity;
mod mssql;
pub(crate) use mssql::page_task_signal;
pub use mssql::{plan_page_task_holder_focus, plan_page_wait_writer_focus};

pub type PageWaitFocusPlan = culprit_protocol::diagnostic_revision::FocusPlan<ActivityWaitFocus>;
pub type DiagnosticFocusPlan = culprit_protocol::diagnostic_revision::FocusPlan<DiagnosticFocus>;

impl DiagnosticEpisode {
    pub fn plan_focus(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<DiagnosticFocusPlan> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if !self.owes_primary_analysis() {
            return Ok(DiagnosticFocusPlan::NotRequired);
        }
        if matches!(self.signal, DiagnosticSignal::LockWait { .. }) {
            return self.plan_blocking_focus(source, original, reference);
        }
        if matches!(self.signal, DiagnosticSignal::Activity { .. }) {
            return self.plan_current_request_work_focus(source, original, reference);
        }
        self.plan_mssql_request(source, original, reference)
    }

    /// One authenticated original row supplies the common request envelope; each native question adds its own
    /// supported identity/scope conditions. A current reader cannot fill a missing original generation or token.
    pub(in crate::telemetry) fn original_request_focus(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<std::result::Result<ActivityRequestFocus, MissingIdentity>> {
        DiagnosticActivityRow { reference, observation: original }.verify(source, &reference.capture_ref())?;
        self.request_from_verified_activity(source, original, reference)
    }

    /// The export includes independently supplied version, capture and row identifiers.
    /// Authenticate those with the row before using the same scope and participant checks.
    pub(in crate::telemetry) fn request_from_activity_export(
        &self,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<ActivityRequestFocus>> {
        let TelemetryRecord::Activity(observation) = &row.record else { return Ok(None) };
        reference.validate_export(source, row)?;
        Ok(self.request_from_verified_activity(source, observation, reference)?.ok())
    }

    fn request_from_verified_activity(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<std::result::Result<ActivityRequestFocus, MissingIdentity>> {
        if !self.activity_scope_for_trigger(source, original)?.same_scope(&self.scope) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        ActivityRequestFocus::from_original(source, original, reference)
    }

    pub(super) fn activity_scope_for_trigger(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
    ) -> Result<DiagnosticScope> {
        let native = source
            .observation
            .activity()
            .filter(|snapshot| snapshot.is_valid())
            .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if self.signal.activity_key() != Some(&original.key)
            || !ObservationBounds::new(self.first_seen_at.as_str(), self.last_seen_at.as_str())
                .is_some_and(|bounds| bounds.contains(&native.at))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        source.diagnostic_scope()
    }
}

pub(super) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
