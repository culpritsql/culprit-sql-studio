//! Concrete retained-evidence interpretation for the native composition roots.
use culprit_evidence::original_projection::remap_integrity;

mod activity;
pub mod checks_synthesis;
pub mod collected_evidence;
pub mod collected_resources;
pub mod incident_history;
pub mod operational_reports;
pub mod report_parts;
mod retained_access;

pub use checks_synthesis::{BUILTIN_RULES_VERSION, ChecksSynthesizer};

#[cfg(test)]
mod tests {
    use super::remap_integrity;
    use culprit_model::error_detail::DeliveryProblem;
    use culprit_model::locate_error;

    #[test]
    fn an_unlocated_cause_gets_the_remapping_sites_locator() {
        let cause = DeliveryProblem::UnsupportedSchema.error();
        let error = remap_integrity(&cause, |error| locate_error!(error));
        let locator = error.diagnostic().unwrap().locator().unwrap();
        assert!(locator.starts_with("culprit_core::retained_synthesis::tests:"));
        assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
    }
}
