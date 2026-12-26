//! The page report determines which authenticated activity frame and earlier page point are needed.
//! Storage supplies those originals. Local and recovered records go through the same proof.
use super::super::ReportRows;
use crate::{
    Observation, ObservationBody,
    facts::EngineFact,
    telemetry::{
        ActivityFrameEvidence, ActivityObservation, CollectionDescription, DiagnosticEpisode, DiagnosticSignal,
        EngineDiagnosis, EngineSignal, SourceObservation, TelemetryRecord,
    },
};
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_mssql::diagnostic_report::{PageEvidence, ReportObservation};
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::diagnostic_revision::RevisionEpisode;

impl DiagnosticEpisode {
    pub(in crate::telemetry::diagnostics) fn native_report_rows<'a>(
        &self,
        report: &'a EngineDiagnosis,
        source: &'a CollectionDescription,
        point: &'a Observation,
    ) -> Option<ReportRows<'a>> {
        let DiagnosticSignal::Engine(EngineSignal::Mssql(signal)) = &self.signal else { return None };
        let EngineDiagnosis::Mssql(report) = report;
        let SourceObservation::Snapshot { header: None, snapshot, scope: Some(EngineFact::Mssql(scope)) } =
            &source.observation
        else {
            return None;
        };
        let ObservationBody::Engine(EngineFact::Mssql(observation)) = &point.body else { return None };
        if !snapshot.accepts(point.stream(), &point.source)
            || !point.is_valid()
            || !source.observation.covers_request()
            || !scope.scope_activity_focus()?.matches_capture_scope(source)
            || !self.is_valid()
        {
            return None;
        }
        let rows = scope.report_observation(
            observation,
            report,
            signal,
            self.native_report(),
            self.history(),
            &source.snapshot_read_context().ok()?,
        )?;
        Some(match rows {
            ReportObservation::Page(proof) => ReportRows::Page(ReportActivityEvidence { source, proof }),
            ReportObservation::CompilationAdmission => ReportRows::CompilationAdmission,
            ReportObservation::RequestMemory => ReportRows::RequestMemory,
        })
    }
}

pub struct ReportActivityEvidence<'a> {
    source: &'a CollectionDescription,
    proof: PageEvidence<'a, ActivityObservation>,
}

impl ReportActivityEvidence<'_> {
    pub fn activity(&self) -> &DiagnosticEvidenceRef {
        self.proof.activity()
    }

    pub fn related_page(&self) -> Option<&DiagnosticEvidenceRef> {
        self.proof.related_page()
    }

    pub(in crate::telemetry::diagnostics) fn matches_related_page(
        &self,
        source: &CollectionDescription,
        row: &TelemetryRecord,
        receipt: &DiagnosticEvidenceRef,
    ) -> bool {
        row.operational()
            .and_then(|point| point.body.page_wait())
            .is_some_and(|page| self.proof.matches_related_page(source, page, receipt))
    }

    pub fn verify(
        &self,
        frame: &ActivityFrameEvidence<'_>,
        related: Option<(&CollectionDescription, &TelemetryRecord)>,
    ) -> Result<()> {
        let matches = match (&self.proof, related) {
            (PageEvidence::Wait { page, participant, contexts }, None) => {
                let participation = crate::page_wait_blocking_participation(self.source, page, participant, frame)?;
                contexts.iter().eq(participation.references())
            }
            (PageEvidence::Writers { focus, contexts }, Some((source, row))) => {
                *contexts == source.writer_blocking_contexts(focus, row, frame)?
            }
            (PageEvidence::Holders(focus), Some((source, row))) => source.authenticates_task_holder(focus, row, frame),
            _ => false,
        };
        matches.then_some(()).ok_or_else(|| DeliveryProblem::Integrity.error())
    }
}
