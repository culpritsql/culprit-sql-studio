//! Compose native replication measurements with the verified host row and capture context.
use super::{CounterNature, CounterUnit, NativeCounterSet, NativeIdentity, ReplicationGauge, ReplicationGaugeSample};
use culprit_mysql_knowledge::replication_trends as native;
pub(super) use native::Gauge;
use native::{ChannelMeasurements, ChannelUnit};

impl ChannelMeasurements for NativeCounterSet {
    fn identity(&self) -> &NativeIdentity {
        &self.identity
    }

    fn scope(&self) -> crate::MeasurementScope {
        self.scope
    }

    fn property(&self, name: &str) -> Option<&str> {
        self.properties.get(name).map(String::as_str)
    }

    fn gauge(&self, key: &str, unit: ChannelUnit, native_fields: &[&str]) -> Option<u64> {
        let unit = match unit {
            ChannelUnit::Count => CounterUnit::Count,
            ChannelUnit::Seconds => CounterUnit::Seconds,
        };
        self.counters
            .iter()
            .find(|value| {
                value.key == key
                    && value.native_object == native::CHANNEL_SOURCE
                    && native_fields.contains(&value.native_name.as_str())
                    && value.unit == unit
                    && value.nature == CounterNature::Gauge
                    && value.scope == self.scope
            })?
            .value
            .integer()
    }
}

impl From<native::GaugeSample> for ReplicationGaugeSample {
    fn from(sample: native::GaugeSample) -> Self {
        let gauge = match sample.gauge {
            Gauge::ChannelLag => ReplicationGauge::ChannelLag,
            Gauge::CertificationQueue => ReplicationGauge::CertificationQueue,
            Gauge::ApplierQueue => ReplicationGauge::ApplierQueue,
            Gauge::GaleraReceiveQueue => ReplicationGauge::GaleraReceiveQueue,
            Gauge::GaleraSendQueue => ReplicationGauge::GaleraSendQueue,
        };
        Self { binding: sample.binding, gauge, subject: sample.subject, value: sample.value }
    }
}
