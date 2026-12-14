//! Only the current snapshot identifies the saved route of a provider scan.
pub use culprit_checks::views::source_overhead::provider::explain;
use culprit_checks::views::source_overhead::provider::explain_scan;

pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Option<Box<crate::ProviderAcquisitionReport>> {
    let recorded = snapshot.provider_acquisition()?;
    Some(Box::new(explain_scan(recorded, &snapshot.server.engine, &snapshot.connection)))
}

#[cfg(test)]
mod tests;
