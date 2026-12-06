//! Compose native replication measurements with the verified host row and capture context.
use super::{NativeIdentity, ReplicationGauge, ReplicationGaugeSample};
use crate::telemetry::{CounterNature, CounterUnit, NativeCounterSet};
use culprit_mysql_knowledge::replication_trends as native;
pub(super) use native::Gauge;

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
