use culprit_check_kit::replication::{ChannelMeasurement, ChannelObservation, ChannelReading, ChannelTrend};
use culprit_model::{MeasurementScope, NativeIdentity, measurement::CounterUnit};

use crate::replication_trends::{CHANNEL_CAPTURE, ChannelMeasurements, ChannelUnit, channel_lag};

pub const CHANNEL_TREND: ChannelTrend = ChannelTrend { source: CHANNEL_CAPTURE, project };

fn project(row: &ChannelObservation<'_>) -> Option<ChannelReading> {
    if row.source != super::CHANNEL_ROW {
        return None;
    }
    let sample = channel_lag(row)?;
    Some(ChannelReading {
        binding: sample.binding,
        subject: sample.subject,
        measurement: ChannelMeasurement::LagSeconds(sample.value),
    })
}

impl ChannelMeasurements for ChannelObservation<'_> {
    fn identity(&self) -> &NativeIdentity {
        self.identity
    }

    fn scope(&self) -> MeasurementScope {
        MeasurementScope::Server
    }

    fn property(&self, name: &str) -> Option<&str> {
        ChannelObservation::property(self, name)
    }

    fn gauge(&self, key: &str, unit: ChannelUnit, native_fields: &[&str]) -> Option<u64> {
        let unit = match unit {
            ChannelUnit::Count => CounterUnit::Count,
            ChannelUnit::Seconds => CounterUnit::Seconds,
        };
        (self.gauge)(key, unit, native_fields)
    }
}
