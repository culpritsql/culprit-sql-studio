//! Compose native replication measurements with the verified host row and capture context.
use super::*;
use culprit_mysql_knowledge::{member_history, replication_trends as native};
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

enum MemberPoint<'a> {
    Group(&'a MysqlGroupStatistics),
    Galera(&'a MariadbGaleraPoint),
}

impl<'a> MemberPoint<'a> {
    fn from_observation(source: &CollectionDescription, row: &'a crate::Observation) -> Option<Self> {
        use crate::ObservationBody;
        use crate::facts::{EngineFact, MysqlFact};
        match &row.body {
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MysqlGroupReplication(point)))
                if group_point_fits_source(point, source)
                    && row.source == point.source()
                    && point.key().as_ref().ok() == Some(&row.key) =>
            {
                let MysqlGroupReplicationPoint::Statistics(stats) = point.as_ref() else { return None };
                Some(Self::Group(stats))
            }
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MariadbGalera(point)))
                if galera_point_fits_source(point, source)
                    && row.source == point.source()
                    && point.key().as_ref().ok() == Some(&row.key) =>
            {
                Some(Self::Galera(point))
            }
            _ => None,
        }
    }
}

pub(super) fn samples(source: &CollectionDescription, row: &crate::Observation) -> Vec<ReplicationGaugeSample> {
    let samples = match MemberPoint::from_observation(source, row) {
        Some(MemberPoint::Group(stats)) => native::group_gauges(stats),
        Some(MemberPoint::Galera(point)) => native::galera_gauges(point),
        None => return vec![],
    };
    samples.into_iter().map(ReplicationGaugeSample::from).collect()
}

pub(super) fn member_reading(
    source: &CollectionDescription,
    row: &DiagnosticOriginalRow<'_>,
) -> Option<ReplicationMemberReading> {
    let TelemetryRecord::Operational(observation) = row.record else { return None };
    match MemberPoint::from_observation(source, observation)? {
        MemberPoint::Group(stats) => member_history::group_reading(stats, &source.target, row.reference),
        MemberPoint::Galera(point) => member_history::galera_reading(point, row.reference),
    }
}

pub(super) fn engine_trend_context(source: &CollectionDescription) -> Option<NativeReadContext> {
    match &source.observation {
        SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GroupReplicationScope { .. })),
            ..
        } => group_replication_context(source).ok(),
        SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GaleraScope { .. })),
            ..
        } => galera_context(source).ok(),
        _ => None,
    }
}
