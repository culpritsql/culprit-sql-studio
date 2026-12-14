//! The native reservation interpreter uses the host's closed session and lock unions.
pub type RequestMemoryEvidence<'a> =
    culprit_mssql::request_work::memory::report::RequestMemoryEvidence<'a, crate::telemetry::ActivityObservation>;

#[cfg(test)]
pub(crate) mod tests;
