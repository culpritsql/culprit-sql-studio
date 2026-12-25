//! Presentation shared by the CLI and the tool server.

#[cfg(feature = "evidence")]
pub mod archive;
pub mod catalog;
mod change_capture;
pub mod dashboard;
pub mod disclosed;
pub mod disclosure;
pub mod findings;
pub mod local_capture;
pub mod mask;
pub mod native;
pub mod plan_schema;
pub mod query_history;
pub mod records;
pub mod sections;
pub mod statement;
pub use culprit_check_kit::presentation::text;
pub mod waits;

/// An opaque reference to a qualified original. The serialized identity stays private.
pub fn reference(identity: impl serde::Serialize) -> culprit_model::error::Result<String> {
    serde_json::to_vec(&identity)
        .map(|bytes| culprit_model::plan::digest(&bytes))
        .map_err(|_| culprit_model::error_detail::DeliveryProblem::Integrity.error())
        .inspect_err(|_| crate::RequestOperation::presentation_failed())
}
