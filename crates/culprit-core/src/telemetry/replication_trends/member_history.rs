//! Bind the native interval to the authenticated recorded rows.
use super::{CollectionDescription, TelemetryRecord};
use crate::telemetry::DiagnosticOriginalRow;
use culprit_protocol::replication_pressure::replication_scope_complete;

use culprit_mysql_knowledge::member_history::{ReplicationMemberInterval, ReplicationMemberReading};

pub(in crate::telemetry) fn member_reading_in_capture(
    source: &CollectionDescription,
    rows: &[DiagnosticOriginalRow<'_>],
) -> Option<ReplicationMemberReading> {
    let original = source.replication_original()?;
    let mut matching =
        rows.iter().filter_map(|row| original.recorded_member(row.record.operational()?)?.reading(row.reference));
    let reading = matching.next()?;
    matching.next().is_none().then_some(reading)
}

pub(in crate::telemetry) trait ReplicationMemberReceipt {
    fn matches_after(&self, source: &CollectionDescription, record: &TelemetryRecord) -> bool;
}

impl ReplicationMemberReceipt for ReplicationMemberInterval {
    fn matches_after(&self, source: &CollectionDescription, record: &TelemetryRecord) -> bool {
        self.is_valid()
            && replication_scope_complete(source)
            && source.replication_original().is_some_and(|original| {
                record
                    .operational()
                    .and_then(|row| original.recorded_member(row))
                    .and_then(|member| member.reading(&self.after.reference))
                    .as_ref()
                    == Some(&self.after)
            })
    }
}
