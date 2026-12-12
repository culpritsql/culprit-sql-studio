//! The capture union supplies the replacement for each indivisible native receipt.
use crate::telemetry::{
    RecordedManagedInstanceResourceRead, RecordedOperationalRead, RecordedPerformanceCounters,
    RecordedPoolSettingsRead, RecordedQueryHistoryRead,
};
use culprit_protocol::redact::WithholdRecordedRead;

macro_rules! recorded_reads {
    ($($read:ty),+ $(,)?) => {$(
        impl WithholdRecordedRead for $read {
            fn withhold_for_sharing(&mut self, reason: culprit_model::i18n::Message) {
                *self = Self::Unavailable { reason };
            }
        }
    )+};
}

recorded_reads!(
    RecordedManagedInstanceResourceRead,
    RecordedOperationalRead,
    RecordedPerformanceCounters,
    RecordedPoolSettingsRead,
    RecordedQueryHistoryRead,
);
