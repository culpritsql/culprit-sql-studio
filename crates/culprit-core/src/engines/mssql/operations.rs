//! Current requests and operational evidence used in local and incident reports.

use super::Mssql;
use crate::engines::{NativeIncidentReports, NativeOperationalReports, NativeRequests};

impl NativeRequests for Mssql {
    fn explain_pages(&self, pages: &str) -> culprit_model::Result<crate::actual::RequestPageReport> {
        culprit_mssql::query_store::page_server_reads::report::explain_request(pages)
    }

    fn observe_waits(&self, observation: crate::telemetry::RequestWaitObservation<'_>) {
        use crate::telemetry::{DiagnosticSignal, MssqlDiagnosticSignal as Signal};
        let point = observation.point();
        observation.record(
            Signal::request(point).map(DiagnosticSignal::Mssql),
            Signal::pages(point).map(DiagnosticSignal::Mssql),
        );
    }

    fn reports_sql_agent_step(&self) -> bool {
        true
    }

    fn waits_between_statements(&self) -> bool {
        true
    }
}

impl NativeOperationalReports for Mssql {
    fn supports_dataset(&self, dataset: crate::telemetry::NativeDataset) -> bool {
        crate::retained_synthesis::collected_evidence::mssql::operational_projection(dataset).is_some()
    }

    fn populate_dataset(
        &self,
        dataset: crate::telemetry::NativeDataset,
        original: &crate::evidence::NativeProjection<'_>,
        snapshot: &mut crate::SnapshotDraft,
        measured: &mut culprit_evidence::original_projection::finding::OperationalEvidence,
    ) -> culprit_model::Result<()> {
        let project = crate::retained_synthesis::collected_evidence::mssql::operational_projection(dataset)
            .ok_or_else(|| {
                culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error())
            })?;
        project(original, snapshot, measured)
    }

    fn populate_snapshot(
        &self,
        original: &crate::evidence::NativeProjection<'_>,
        header: &crate::telemetry::StateSnapshotDescription,
        snapshot: &mut crate::SnapshotDraft,
        measured: &mut culprit_evidence::original_projection::finding::OperationalEvidence,
    ) -> culprit_model::Result<()> {
        crate::retained_synthesis::collected_evidence::mssql::apply_operational_population(
            snapshot, original, header, measured,
        )
    }

    fn explain_local_report(
        &self,
        kind: crate::LocalCaptureAnalysisKind,
        read: &crate::telemetry::VerifiedOperationalRead,
        context: culprit_protocol::NativeReadContext,
        access: culprit_model::engine_access::EngineAccess,
    ) -> culprit_model::Result<crate::LocalSnapshotReport> {
        let crate::LocalCaptureAnalysisKind::Mssql(kind) = kind else {
            return Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()));
        };
        kind.explain_retained_read(read, context, access)
    }
}

impl NativeIncidentReports for Mssql {
    fn validate_dataset(
        &self,
        dataset: crate::telemetry::NativeDataset,
        point: Option<&crate::Observation>,
    ) -> culprit_model::Result<()> {
        crate::retained_synthesis::checks_synthesis::explanations::mssql::incident_sample(dataset, point).map(|_| ())
    }

    fn explain_dataset(
        &self,
        dataset: crate::telemetry::NativeDataset,
        original: &crate::evidence::NativeProjection<'_>,
        position: usize,
        engine: crate::retained_synthesis::RetainedAccess<'_>,
    ) -> culprit_model::Result<crate::retained_synthesis::checks_synthesis::explanations::Explanation> {
        crate::retained_synthesis::checks_synthesis::explanations::mssql::explain_incident_dataset(
            dataset, original, position, engine,
        )
    }

    fn job_context<'a>(
        &self,
        original: &'a crate::evidence::NativeProjection<'a>,
    ) -> Option<Box<dyn crate::RetainedJobContext<'a> + 'a>> {
        crate::retained_synthesis::checks_synthesis::explanations::mssql::retained_job_context(original)
    }

    fn focused_lock_guidance(
        &self,
        head: &culprit_model::ActivityKey,
        wait_type: &str,
        lock: &crate::blocking::LockWait,
    ) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)> {
        culprit_mssql::activity::locks::focused_lock_guidance(head, wait_type, lock, |native| match native {
            crate::blocking::NativeLockEvidence::MssqlObject(point) => Some(point.as_ref()),
            _ => None,
        })
    }
}
