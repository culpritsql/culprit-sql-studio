//! Reconstruct one bounded question from retained native evidence, independently of episode lifecycle.
use super::{
    ActivityObservation, ActivityRequestFocus, ActivityScopeBasis, ActivityWaitFocus, CollectionDescription,
    CollectionStop, DiagnosticEvidenceRef, DiagnosticFocus, ObservationBounds, Result,
};
use crate::telemetry::{DiagnosticActivityRow, DiagnosticEpisode, DiagnosticScope, DiagnosticSignal};
use crate::telemetry::{ExportedRecord, MssqlDiagnosticSignal, TelemetryRecord};
use culprit_model::error::Error;
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;
mod mssql;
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
    ) -> Result<Option<ActivityRequestFocus>> {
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
        self.request_from_verified_activity(source, observation, reference)
    }

    fn request_from_verified_activity(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<Option<ActivityRequestFocus>> {
        if !self.activity_scope_for_trigger(source, original)?.same_scope(&self.scope) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        ActivityRequestFocus::from_original(source, original, reference)
    }

    fn activity_scope_for_trigger(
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
            || !ObservationBounds::new(&self.first_seen_at, &self.last_seen_at)
                .is_some_and(|bounds| bounds.contains(&native.at))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        source.diagnostic_scope()
    }

    /// Reconstruct a question from an original baseline row authenticated by the caller's outbox/recovery owner.
    /// Receipt derivation checks consistency here; it cannot prove manifest membership or authenticate storage.
    /// Native visibility may be partial, and a resolved episode may still owe analysis of its original evidence.
    pub fn plan_page_wait_focus(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<PageWaitFocusPlan> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageWait { statement_identity, resource, .. }) =
            &self.signal
        else {
            return Ok(PageWaitFocusPlan::NotRequired);
        };
        if !self.owes_primary_analysis() {
            return Ok(PageWaitFocusPlan::NotRequired);
        }
        DiagnosticActivityRow { reference, observation: original }.verify(source, &reference.capture_ref())?;
        let scope = self.activity_scope_for_trigger(source, original)?;
        if scope.source != self.scope.source
            || scope.target.telemetry_id()? != self.scope.target.telemetry_id()?
            || scope.population != self.scope.population
            || scope.measurement_scope != self.scope.measurement_scope
            || scope.partition != self.scope.partition
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let Some(participant) = ActivityRequestFocus::from_original(source, original, reference)? else {
            return Ok(PageWaitFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity));
        };
        if self.scope.native_epoch.is_none()
            || statement_identity.is_none()
            || original.scope != ActivityScopeBasis::RequestDatabase
            || original.wait.as_ref().and_then(|wait| wait.native_type.as_ref()).is_none()
        {
            return Ok(PageWaitFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity));
        }
        let focus = ActivityWaitFocus { participant, resource: resource.clone() };
        if !self.matches_page_wait_focus(&focus) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(PageWaitFocusPlan::Ready(Box::new(focus)))
    }
}

pub(super) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
