pub use culprit_model::waits::{LogRateGovernanceReason, WaitClass, WaitMechanism};
pub use culprit_protocol::wait_semantics::{
    MAX_NATIVE_WAIT_CATEGORIES, MAX_NATIVE_WAIT_CATEGORY_BYTES, MAX_NATIVE_WAIT_NAME_BYTES, NativeWaitMeaning,
    QueryWaitSemantics, WaitCaptureCoverage, WaitCaptureState, WaitDisposition,
};

/// Bind portable counter evidence to the native mechanism and admitted collection.
pub(crate) trait WaitCounterBinding {
    fn is_valid_for(&self, engine: crate::EngineId) -> bool;
    fn fits_source(&self, source: &super::CollectionDescription) -> bool;
}

#[cfg(test)]
mod tests;
