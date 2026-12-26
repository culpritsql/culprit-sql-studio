//! Bind the selected page-history declaration to the concrete telemetry and report unions.
use crate::{
    LocalCaptureAnalysisKind, LocalSnapshotReport,
    local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport},
    retained_synthesis::collected_evidence::native_operations::{CaptureRegistration, ReadProjection},
    telemetry::{CollectionDescription, TelemetryRecord},
};
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::suspect_pages::{self, READ};
use culprit_mssql_portable::capture::LabelledSection;

fn check_sample(source: &CollectionDescription, row: &crate::Observation) -> culprit_model::Result<()> {
    suspect_pages::read_rows(source, &[row], true).map(drop)
}

pub(crate) const REGISTRATION: CaptureRegistration = CaptureRegistration {
    claims: |key| READ.owns_retained_read(key),
    check_description: |source| suspect_pages::recorded_context(source).map(drop),
    check_record: |source, record| {
        let TelemetryRecord::Operational(row) = record else { return Err(CollectionStop::InvalidPage.error()) };
        check_sample(source, row)
    },
    plain_records: false,
    meaning: ReadProjection::Selected {
        source: READ.selected.source,
        check_sample,
        kind: LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::Section(LabelledSection::SuspectPages)),
        publish: |source| {
            let description = suspect_pages::recorded_description(source)?;
            let snapshot = source.observation.snapshot().ok_or_else(|| CollectionStop::InvalidPage.error())?;
            READ.public_context(&description, snapshot).map(crate::telemetry::publication::SelectedContext::Mssql)
        },
        project: |read| {
            let retained = suspect_pages::read_capture(read)?;
            Ok(LocalSnapshotReport::Mssql(MssqlSnapshotReport::Section {
                section: LabelledSection::SuspectPages,
                report: Box::new((READ.selected.section)(&retained)?),
            }))
        },
    },
};
