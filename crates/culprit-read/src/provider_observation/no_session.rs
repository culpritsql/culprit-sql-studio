//! A work record without a value, for tests that only observe the operation.
use culprit_model::Result;
use culprit_protocol::read_metrics::{NativeSummary, NativeWork};

/// The record of a host whose reads never open a session that an engine measures itself.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub enum NoSession {}
impl NativeSummary for NoSession {
    fn is_valid(&self) -> bool {
        match *self {}
    }
}
impl NativeWork for NoSession {
    type Source = ();
    type Summary = Self;
    fn is_valid(&self) -> bool {
        match *self {}
    }
    fn has_unconfirmed_work(&self) -> bool {
        match *self {}
    }
    fn is_settled(&self) -> bool {
        match *self {}
    }
    fn is_unobserved_after_failed_acquisition(&self) -> bool {
        match *self {}
    }
    fn summary(&self, _: Option<&Self::Source>) -> Result<Self> {
        match *self {}
    }
}
