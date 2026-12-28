//! An archive read can carry shared metrics but no session receipt without a producer.

use crate::telemetry::CollectionDescription;
use culprit_protocol::read_metrics::{NativeSummary, NativeWork, ReadCost};

#[derive(serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub enum NativeSessionReadWork {}

impl NativeSessionReadWork {
    pub fn record_cost(&self, _: &CollectionDescription, _: &mut ReadCost) {
        match *self {}
    }

    pub fn has_settled_measurement_for(&self, _: &CollectionDescription) -> bool {
        match *self {}
    }
}

impl NativeSummary for NativeSessionReadWork {
    fn is_valid(&self) -> bool {
        match *self {}
    }
}

impl culprit_check_kit::acquisition::ExplainNativeWork for NativeSessionReadWork {
    fn explain_native_interval(
        &self,
    ) -> culprit_model::Result<culprit_model::reports::source_overhead::SourceNativeIntervalExplanation> {
        match *self {}
    }
}

impl NativeWork for NativeSessionReadWork {
    type Source = CollectionDescription;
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
    fn summary(&self, _: Option<&Self::Source>) -> culprit_model::Result<Self::Summary> {
        match *self {}
    }
}

pub(super) fn only_probed_profile(
    _: &culprit_model::EngineId,
    _: &super::ReadWorkMetrics,
    _: &culprit_protocol::ReadConnectionPhase,
    _: culprit_model::ErrorCode,
) -> bool {
    false
}
