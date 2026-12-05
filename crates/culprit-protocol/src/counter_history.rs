//! Continuity of native counter readings across distinct captures of the same scoped record.
use crate::{DiagnosticEvidenceRef, NativeRecordIdentity};
use culprit_model::{Counter, ObservationBounds};
use std::time::Duration;

/// Maximum separation of observations admitted to the same counter history.
pub const MAX_COUNTER_HISTORY_SPAN: Duration = Duration::from_secs(60 * 60);

pub struct CounterEndpoint<'a> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub at: &'a str,
    pub value: &'a str,
}

impl CounterEndpoint<'_> {
    pub fn increase_from(&self, earlier: &Self, source_name: &str) -> Option<u64> {
        let bounds = ObservationBounds::new(earlier.at, self.at)?;
        if !bounds.has_positive_duration()
            || !bounds.duration_at_most(MAX_COUNTER_HISTORY_SPAN)
            || earlier.reference.source_scope_id != self.reference.source_scope_id
            || earlier.reference.capture == self.reference.capture
            || earlier.reference.native_key != self.reference.native_key
            || !matches!(&self.reference.native_key, NativeRecordIdentity::Operational { source, .. } if source == source_name)
            || !earlier.reference.is_valid()
            || !self.reference.is_valid()
        {
            return None;
        }
        let current = Counter::parse(self.value).ok()?;
        let prior = Counter::parse(earlier.value).ok()?;
        current.get().checked_sub(prior.get()).filter(|delta| *delta > 0)
    }
}
