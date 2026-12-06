//! Native reads that can run under a source-issued safety profile.

#[derive(Clone, Copy)]
pub enum ProfiledRead {
    Activity,
    DeadlockHistory,
    Settings,
    Blocking,
    MetadataLocks,
    CurrentRequestWork,
}
