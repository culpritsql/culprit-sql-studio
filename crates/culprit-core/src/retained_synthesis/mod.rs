//! Concrete retained-evidence interpretation for the native composition roots.
use culprit_evidence::original_projection::remap_integrity;

mod activity;
pub mod checks_synthesis;
pub mod collected_evidence;
pub mod collected_resources;
pub mod incident_history;
mod later_history;
pub mod operational_reports;
pub mod report_parts;
mod retained_access;

pub use checks_synthesis::{BUILTIN_RULES_VERSION, ChecksSynthesizer, EarlierAnalyses, EarlierAnswers};
pub use later_history::LaterHistory;
pub use retained_access::RetainedAccess;

impl crate::telemetry::CollectionDescription {
    /// The native union binds the declared event source to its registered engine and partition.
    pub(crate) fn retained_deadlocks(
        &self,
        owner: culprit_model::Engine,
    ) -> culprit_model::Result<culprit_evidence::original_projection::deadlocks::History<'_>> {
        let invalid = || culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source"));
        if !self.partition.places_events() {
            return Err(invalid());
        }
        let history = self.observation.events().ok_or_else(invalid)?;
        culprit_evidence::original_projection::deadlocks::History::bind(&self.source, &self.target, history, owner)
    }
}

#[cfg(test)]
mod tests {
    use super::remap_integrity;
    use culprit_model::error_detail::DeliveryProblem;
    use culprit_model::locate_error;

    #[test]
    fn an_unlocated_cause_gets_the_remapping_sites_locator() {
        let cause = DeliveryProblem::UnsupportedSchema.error();
        let error = remap_integrity(&cause, |error| locate_error!(error));
        let locator = error.diagnostic().unwrap().locator_in_test().unwrap();
        assert!(locator.starts_with("culprit_core::retained_synthesis::tests:"));
        assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
    }
}
