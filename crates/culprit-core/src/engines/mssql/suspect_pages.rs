//! Bind the selected page-history declaration to the concrete telemetry and report unions.
use crate::{
    LocalCaptureAnalysisKind, LocalSnapshotReport,
    local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport},
    retained_synthesis::collected_evidence::native_operations::{CaptureRegistration, ReadProjection},
    telemetry::{TelemetryRecord, retained_suspect_pages, retained_suspect_pages_from_captured, suspect_page_context},
};
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::suspect_pages;

pub(crate) const REGISTRATION: CaptureRegistration = CaptureRegistration {
    claims: suspect_pages::owns_retained_read,
    check_description: |source| suspect_page_context(source).map(drop),
    check_record: |source, record| {
        let TelemetryRecord::Operational(row) = record else { return Err(CollectionStop::InvalidPage.error()) };
        retained_suspect_pages(source, &[row], true).map(drop)
    },
    plain_records: false,
    meaning: ReadProjection::Selected {
        kind: LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::SuspectPages),
        project: |read| {
            let retained = retained_suspect_pages_from_captured(read)?;
            Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::SuspectPages(Box::new(suspect_pages::from_retained(
                &retained,
            )?))))
        },
    },
};
