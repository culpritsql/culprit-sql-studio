//! Bind the native interval to the authenticated recorded rows.
use super::*;

pub use culprit_mysql_knowledge::member_history::{
    ReplicationMemberCondition, ReplicationMemberCounters, ReplicationMemberIdentity, ReplicationMemberInterval,
    ReplicationMemberReading,
};

pub(in crate::telemetry) fn member_reading_in_capture(
    source: &CollectionDescription,
    rows: &[DiagnosticOriginalRow<'_>],
) -> Option<ReplicationMemberReading> {
    let mut matching = rows.iter().filter_map(|row| mysql::member_reading(source, row));
    let reading = matching.next()?;
    matching.next().is_none().then_some(reading)
}

pub(in crate::telemetry) trait ReplicationMemberReceipt {
    fn matches_after(&self, source: &CollectionDescription, record: &TelemetryRecord) -> bool;
    fn source(&self) -> ProviderIncidentSource;
}

impl ReplicationMemberReceipt for ReplicationMemberInterval {
    fn matches_after(&self, source: &CollectionDescription, record: &TelemetryRecord) -> bool {
        let row = DiagnosticOriginalRow { reference: &self.after.reference, record };
        self.is_valid()
            && replication_scope_complete(source)
            && mysql::member_reading(source, &row).as_ref() == Some(&self.after)
    }

    fn source(&self) -> ProviderIncidentSource {
        match self.after.member {
            ReplicationMemberIdentity::Galera { .. } => ProviderIncidentSource::GaleraComponent,
            ReplicationMemberIdentity::MysqlGroup { .. } => ProviderIncidentSource::GroupMembership,
        }
    }
}
