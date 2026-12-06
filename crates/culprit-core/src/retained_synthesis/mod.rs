//! Concrete retained-evidence interpretation for the native composition roots.
use culprit_model::{Error, error_detail::DeliveryProblem};

pub mod archived_advice;
pub mod checks_synthesis;
pub mod collected_context;
pub mod collected_evidence;
pub mod collected_resources;
pub mod incident_history;
pub mod operational_reports;
mod original_projection;
mod output_budget;
pub mod report_parts;
mod retained_access;
mod retained_plan;

pub use checks_synthesis::{BUILTIN_RULES_VERSION, ChecksSynthesizer};

pub(crate) fn remap_integrity(cause: &Error, locate: impl FnOnce(Error) -> Error) -> Error {
    let error = DeliveryProblem::Integrity.error();
    if cause.diagnostic().is_some() { error.with_diagnostic_from(cause) } else { locate(error) }
}

pub use original_projection::operational_read as operational_read_from_original;

#[cfg(test)]
mod tests {
    use super::{
        BUILTIN_RULES_VERSION, ChecksSynthesizer, DeliveryProblem, Error, checks_synthesis,
        operational_read_from_original, original_projection, remap_integrity,
    };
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
