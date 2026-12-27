//! Bind the selected page-history declaration to the concrete telemetry and report unions.
use crate::{
    retained_synthesis::collected_evidence::native_operations::{CaptureRegistration, SelectedReport},
    telemetry::TelemetryRecord,
};
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::suspect_pages::{self, READ};

pub(crate) const REGISTRATION: CaptureRegistration = CaptureRegistration {
    claims: |key| READ.owns_retained_read(key),
    check_description: |source| suspect_pages::recorded_context(source).map(drop),
    check_record: |source, record| {
        let TelemetryRecord::Operational(row) = record else { return Err(CollectionStop::InvalidPage.error()) };
        suspect_pages::read_rows(source, &[row], true).map(drop)
    },
    meaning: SelectedReport {
        source: READ.selected.source,
        publish: |source| {
            let description = suspect_pages::recorded_description(source)?;
            let snapshot = source.observation.snapshot().ok_or_else(|| CollectionStop::InvalidPage.error())?;
            READ.public_context(&description, snapshot).map(crate::telemetry::publication::SelectedContext::Mssql)
        },
    },
};
