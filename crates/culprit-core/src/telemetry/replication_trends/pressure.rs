//! Reopened measurements must come from the same complete native observation and database role.
use super::{
    CollectionDescription, ReplicationGauge, ReplicationGaugeSample, ReplicationPressureTrigger, TelemetryRecord,
    replication_scope_complete, replication_trend_context,
};
use crate::telemetry::ProviderIncidentSource;
use culprit_mysql_knowledge::replication_trends::MysqlReplicationGauge;

impl CollectionDescription {
    pub(in crate::telemetry) fn replication_pressure_persists(
        &self,
        trigger: &ReplicationPressureTrigger,
        row: &TelemetryRecord,
    ) -> bool {
        if !replication_scope_complete(self)
            || !replication_trend_context(self)
                .is_some_and(|context| context.database_writable == trigger.database_writable)
        {
            return false;
        }
        let mut matches = ReplicationGaugeSample::from_record(self, row).into_iter().filter(|sample| {
            sample.gauge == trigger.gauge && sample.binding == trigger.binding && sample.subject == trigger.subject
        });
        matches.next().is_some_and(|sample| trigger.elevated(sample.value)) && matches.next().is_none()
    }
}

impl ReplicationGauge {
    pub fn incident_source(self) -> ProviderIncidentSource {
        match self {
            Self::Postgres(_) => ProviderIncidentSource::PostgresSlots,
            Self::Mysql(MysqlReplicationGauge::ChannelLag) => ProviderIncidentSource::MysqlChannels,
            Self::Mysql(MysqlReplicationGauge::CertificationQueue | MysqlReplicationGauge::ApplierQueue) => {
                ProviderIncidentSource::GroupMembership
            }
            Self::Mysql(MysqlReplicationGauge::GaleraReceiveQueue | MysqlReplicationGauge::GaleraSendQueue) => {
                ProviderIncidentSource::GaleraComponent
            }
        }
    }
}
