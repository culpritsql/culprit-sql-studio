//! Bind recorded acquisition explanations to the observations of one snapshot.
pub use culprit_checks::views::source_overhead::{explain, explain_recorded};

pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Vec<crate::HistoricalSourceOverhead> {
    culprit_checks::views::source_overhead::history(snapshot.source_acquisitions())
}

#[cfg(test)]
mod history {
    mod tests;
}
#[cfg(test)]
mod tests;
