//! What the shared records make of PostgreSQL's own facts.

#[path = "retention/tests.rs"]
mod retention_tests;
pub(in crate::telemetry) mod transaction_metadata {
    pub(in crate::telemetry) mod tests;
    mod xmin_tests;
}
