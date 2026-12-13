use super::ReplicationGauge;
use crate::telemetry::{CollectionDescription, ReplicationFact, ReplicationObservation};
use crate::telemetry::{MysqlReplicationGauge, PostgresReplicationGauge};
use culprit_check_kit::replication::{ChannelMeasurement, ChannelObservation};
use culprit_model::ObservationBounds;
use culprit_model::native_counters::CounterNature;
use culprit_protocol::replication_pressure::ReplicationGaugeSample;

pub(super) fn sample(
    source: &CollectionDescription,
    row: &ReplicationObservation,
) -> Option<ReplicationGaugeSample<ReplicationGauge>> {
    let policy = crate::engines::native_spec_for_id(&source.target.engine()).replication_channel()?;
    if source.source.as_str() != policy.source {
        return None;
    }
    let ReplicationFact::Native(point) = &row.fact else { return None };
    let data = &point.measurements;
    if data.scope != culprit_model::MeasurementScope::Server {
        return None;
    }
    let gauge = |key: &str, unit, names: &[&str]| {
        data.counters
            .iter()
            .find(|value| {
                value.key == key
                    && value.native_object == row.source
                    && names.contains(&value.native_name.as_str())
                    && value.unit == unit
                    && value.nature == CounterNature::Gauge
                    && value.scope == data.scope
            })?
            .value
            .integer()
    };
    let bounds = source
        .observation
        .snapshot()
        .and_then(|header| ObservationBounds::new(&header.observed_from, &header.observed_until));
    let reading = (policy.project)(&ChannelObservation {
        source: &row.source,
        identity: &data.identity,
        properties: &data.properties,
        slot: point.slot_name.as_deref(),
        session: point.session.as_ref(),
        bounds,
        gauge: &gauge,
    })?;
    let (gauge, value) = match reading.measurement {
        ChannelMeasurement::RetainedWalBytes(value) => {
            (ReplicationGauge::Postgres(PostgresReplicationGauge::RetainedWal), value)
        }
        ChannelMeasurement::SenderReplayBytes(value) => {
            (ReplicationGauge::Postgres(PostgresReplicationGauge::SenderReplayBytes), value)
        }
        ChannelMeasurement::LagSeconds(value) => (ReplicationGauge::Mysql(MysqlReplicationGauge::ChannelLag), value),
    };
    Some(ReplicationGaugeSample { gauge, value, binding: reading.binding, subject: reading.subject })
}
