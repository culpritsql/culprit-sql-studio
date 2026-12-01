//! SQL Server page-wait writer and task-holder focus planning.
use super::*;

mod holders;
mod writers;
pub use holders::plan_page_task_holder_focus;
pub use writers::{plan_page_wait_writer_focus, supports_page_wait_writers};

/// Receipt consistency over the exact canonical page row. Its caller authenticates the manifest/storage;
/// serialization alone cannot grant a native member, original role or a durable capture revision.
fn verify_page_reference(
    source: &CollectionDescription,
    page: &PageWaitObservation,
    reference: &DiagnosticEvidenceRef,
) -> Result<()> {
    if !page.fits_source_scope(source)
        || !source.observation.snapshot().is_some_and(|snapshot| reference.row_ordinal < snapshot.records)
    {
        return Err(invalid());
    }
    let row = crate::Observation::sample(
        page.source.clone(),
        page.key()?,
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(Box::new(
            page.clone(),
        )))),
    );
    reference.validate_canonical_record(source, &TelemetryRecord::Operational(row))
}
