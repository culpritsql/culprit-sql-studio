pub use culprit_model::waits::{LogRateGovernanceReason, WaitClass, WaitMechanism};
pub use culprit_protocol::wait_semantics::{
    MAX_NATIVE_WAIT_CATEGORIES, MAX_NATIVE_WAIT_CATEGORY_BYTES, MAX_NATIVE_WAIT_NAME_BYTES, NativeWaitMeaning,
    QueryWaitSemantics, WaitCaptureCoverage, WaitCaptureState, WaitDisposition,
};

#[cfg(test)]
mod tests;
