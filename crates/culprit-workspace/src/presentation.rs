//! Presentation shared by the CLI and the tool server.

#[cfg(feature = "evidence")]
pub mod archive;
pub mod catalog;
pub mod dashboard;
pub mod disclosed;
pub mod disclosure;
pub mod findings;
pub mod local_capture;
pub mod mask;
pub mod native;
pub mod plan_schema;
pub mod records;
pub mod sections;
pub mod statement;
pub use culprit_check_kit::{counter_period::CounterPeriod, presentation::text};
pub mod waits;

/// An opaque reference to a qualified original. The serialized identity stays private.
pub fn reference(identity: impl serde::Serialize) -> culprit_model::error::Result<String> {
    culprit_model::Digest::json(&identity)
        .map(culprit_model::Digest::into_string)
        .map_err(|_| culprit_model::error_detail::DeliveryProblem::Integrity.error())
        .inspect_err(|_| crate::RequestOperation::presentation_failed())
}

#[cfg(test)]
mod tests {
    use super::reference;
    use culprit_model::error_detail::DeliveryProblem;
    use serde_json::json;

    #[test]
    fn non_string_map_keys_fail_with_integrity_error() {
        let error = reference(std::collections::BTreeMap::from([((1, 2), 0)])).unwrap_err();
        assert_eq!(json!(error), json!(DeliveryProblem::Integrity.error()));
    }
}
