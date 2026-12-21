//! Validate the source, counter schema and scope of original operational measurements.

pub trait NativeSamples: Send + Sync {
    fn accepts_space(&self) -> bool {
        false
    }

    fn claims_counter_set(&self, _sample: &culprit_model::native_counters::NativeCounterSet, _source: &str) -> bool {
        false
    }

    fn valid_portable_counter_set(
        &self,
        sample: &culprit_model::native_counters::NativeCounterSet,
        observed: &culprit_protocol::ObservedSample<'_>,
    ) -> bool {
        observed.scope == sample.scope && sample.is_valid() && sample.key().is_ok_and(|key| key == observed.key)
    }

    fn unscoped_verdict(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _row: &crate::Observation,
    ) -> culprit_model::Result<Option<bool>> {
        Ok(None)
    }

    fn wait_counter_fits_source(
        &self,
        _row: &culprit_protocol::wait_semantics::WaitCounterObservation,
        _source: &crate::telemetry::CollectionDescription,
    ) -> bool {
        false
    }
}

impl NativeSamples for super::Portable {}

impl dyn NativeSamples {
    pub(crate) fn claimed_counter_set_owner(
        sample: &culprit_model::native_counters::NativeCounterSet,
        source: &str,
    ) -> culprit_model::OwnerWalkResult<Option<culprit_model::EngineId>> {
        super::registry::builtin()
            .claimant(|spec| spec.samples().claims_counter_set(sample, source))
            .map(|owner| owner.map(|entry| entry.id().clone()))
    }

    pub(crate) fn counter_set_fits_owner(
        sample: &culprit_model::native_counters::NativeCounterSet,
        source: &str,
        expected: &culprit_model::EngineId,
    ) -> bool {
        Self::claimed_counter_set_owner(sample, source).is_ok_and(|owner| owner.is_none_or(|id| id == *expected))
    }

    pub(crate) fn portable_counter_set_is_valid(
        sample: &culprit_model::native_counters::NativeCounterSet,
        observed: &culprit_protocol::ObservedSample<'_>,
    ) -> bool {
        if observed.scope != sample.scope || !sample.is_valid() || !sample.key().is_ok_and(|key| key == observed.key) {
            return false;
        }
        super::registry::builtin()
            .claimant(|spec| spec.samples().claims_counter_set(sample, observed.source))
            .is_ok_and(|owner| {
                owner.is_none_or(|entry| entry.spec.samples().valid_portable_counter_set(sample, observed))
            })
    }
}
