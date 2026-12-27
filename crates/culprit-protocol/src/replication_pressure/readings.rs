//! Each gauge has one native subject and one immutable row position per capture.
use super::{ReplicationMeasurement, ReplicationSource};
use crate::CollectionStop;
use culprit_model::{NativeIdentity, Result};
use std::collections::BTreeMap;

/// The binding includes every native qualifier needed to compare this subject.
pub struct ReplicationGaugeSample<Gauge> {
    pub binding: NativeIdentity,
    pub gauge: Gauge,
    pub subject: String,
    pub value: u64,
}

impl<Gauge> ReplicationGaugeSample<Gauge> {
    /// The same value among the gauges of all engines.
    pub fn of_host<Host: From<Gauge>>(self) -> ReplicationGaugeSample<Host> {
        let Self { binding, gauge, subject, value } = self;
        ReplicationGaugeSample { binding, gauge: gauge.into(), subject, value }
    }
}

#[derive(Clone, Debug)]
pub struct ReplicationGaugeReading {
    pub row: usize,
    pub value: u64,
    pub subject: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReplicationGaugeKey<Gauge> {
    // Keep derived change rows in the canonical binding-digest order used by archived comparisons.
    binding_digest: String,
    pub gauge: Gauge,
    pub binding: NativeIdentity,
}

#[derive(Clone, Debug)]
pub struct ReplicationReadings<Gauge>(BTreeMap<ReplicationGaugeKey<Gauge>, ReplicationGaugeReading>);

impl<Gauge: ReplicationMeasurement + Ord> ReplicationReadings<Gauge> {
    pub fn from_records<'a, Source: ReplicationSource<Gauge = Gauge>>(
        source: &Source,
        records: impl IntoIterator<Item = &'a Source::Record>,
    ) -> Result<Self>
    where
        Source::Record: 'a,
    {
        let mut readings = BTreeMap::new();
        for (row, record) in records.into_iter().enumerate() {
            for sample in source.replication_samples(record) {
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

    pub fn for_subject(&self, gauge: Gauge, binding: &NativeIdentity) -> Option<&ReplicationGaugeReading> {
        self.get(&ReplicationGaugeKey { gauge, binding_digest: binding.key().ok()?, binding: binding.clone() })
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ReplicationGaugeKey<Gauge>, &ReplicationGaugeReading)> {
        self.0.iter()
    }

    pub fn get(&self, key: &ReplicationGaugeKey<Gauge>) -> Option<&ReplicationGaugeReading> {
        self.0.get(key)
    }

    /// A material increase must still be present in a third compatible capture. A plateau remains pressure.
    pub fn confirmed<'a>(
        &'a self,
        baseline: &'a Self,
        increase: &'a Self,
    ) -> impl Iterator<Item = ReplicationPressureConfirmation<'a, Gauge>> {
        self.iter().filter_map(|(key, current)| {
            let baseline = baseline.get(key)?;
            let increase = increase.get(key)?;
            (key.gauge.observed_growth(baseline.value, increase.value)
                && key.gauge.observed_growth(baseline.value, current.value))
            .then_some(ReplicationPressureConfirmation { key, baseline, increase, current })
        })
    }
}

pub struct ReplicationPressureConfirmation<'a, Gauge> {
    pub key: &'a ReplicationGaugeKey<Gauge>,
    pub baseline: &'a ReplicationGaugeReading,
    pub increase: &'a ReplicationGaugeReading,
    pub current: &'a ReplicationGaugeReading,
}
