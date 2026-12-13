//! Each gauge has one native subject and one immutable row position per capture.
use super::{ReplicationGauge, ReplicationGaugeSample};
use crate::telemetry::{CollectionDescription, TelemetryRecord};
use culprit_model::{NativeIdentity, Result};
use culprit_protocol::CollectionStop;
use culprit_protocol::replication_pressure::ReplicationMeasurement;
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub struct ReplicationGaugeReading {
    pub row: usize,
    pub value: u64,
    pub subject: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReplicationGaugeKey {
    // Keep derived change rows in the canonical binding-digest order used by archived comparisons.
    binding_digest: String,
    pub gauge: ReplicationGauge,
    pub binding: NativeIdentity,
}

#[derive(Clone, Debug)]
pub struct ReplicationReadings(BTreeMap<ReplicationGaugeKey, ReplicationGaugeReading>);

impl ReplicationReadings {
    pub fn from_records<'a>(
        source: &CollectionDescription,
        records: impl IntoIterator<Item = &'a TelemetryRecord>,
    ) -> Result<Self> {
        let mut readings = BTreeMap::new();
        for (row, record) in records.into_iter().enumerate() {
            for sample in ReplicationGaugeSample::from_record(source, record) {
                if !sample.binding.is_valid() {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
                let key = ReplicationGaugeKey {
                    binding_digest: sample.binding.key()?,
                    gauge: sample.gauge,
                    binding: sample.binding,
                };
                let reading = ReplicationGaugeReading { row, value: sample.value, subject: sample.subject };
                if readings.insert(key, reading).is_some() {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
        }
        Ok(Self(readings))
    }

    pub fn for_subject(&self, gauge: ReplicationGauge, binding: &NativeIdentity) -> Option<&ReplicationGaugeReading> {
        self.get(&ReplicationGaugeKey { gauge, binding_digest: binding.key().ok()?, binding: binding.clone() })
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ReplicationGaugeKey, &ReplicationGaugeReading)> {
        self.0.iter()
    }

    pub fn get(&self, key: &ReplicationGaugeKey) -> Option<&ReplicationGaugeReading> {
        self.0.get(key)
    }

    /// A material increase must still be present in a third compatible capture. A plateau remains pressure.
    pub fn confirmed<'a>(
        &'a self,
        baseline: &'a Self,
        increase: &'a Self,
    ) -> impl Iterator<Item = ReplicationPressureConfirmation<'a>> {
        self.iter().filter_map(|(key, current)| {
            let baseline = baseline.get(key)?;
            let increase = increase.get(key)?;
            (key.gauge.observed_growth(baseline.value, increase.value)
                && key.gauge.observed_growth(baseline.value, current.value))
            .then_some(ReplicationPressureConfirmation { key, baseline, increase, current })
        })
    }
}

pub struct ReplicationPressureConfirmation<'a> {
    pub key: &'a ReplicationGaugeKey,
    pub baseline: &'a ReplicationGaugeReading,
    pub increase: &'a ReplicationGaugeReading,
    pub current: &'a ReplicationGaugeReading,
}

pub fn replication_scope_complete(source: &CollectionDescription) -> bool {
    source.observation.snapshot().is_some_and(|snapshot| {
        !snapshot.sources.is_empty()
            && snapshot.sources.iter().all(|coverage| {
                coverage.complete_scope
                    && coverage.error_code.is_none()
                    && coverage.stopped.is_none()
                    && matches!(
                        coverage.state,
                        culprit_model::coverage::SourceState::Collected | culprit_model::coverage::SourceState::Empty
                    )
            })
    })
}
