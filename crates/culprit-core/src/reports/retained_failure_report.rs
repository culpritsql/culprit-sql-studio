//! Bind the diagnostic source union of the native engine roster.
pub type RetainedFailureReport =
    culprit_protocol::reports::retained_failure_report::RetainedFailureReport<crate::telemetry::DiagnosticSourceKind>;
