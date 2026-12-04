//! One native channel read for the app and export; server-wide channels never become database-specific lag.
mod fields;
mod receiver;
#[cfg(test)]
mod tests;
use super::*;
use crate::connect::Flavor;
use culprit_core::{MeasurementScope, telemetry::*};
use std::collections::BTreeMap;
pub(crate) const SOURCE: &str = "replication-channels";
pub(crate) fn query(flavor: Flavor, version: &str) -> &'static str {
    culprit_mysql_knowledge::operations::replication_query(flavor.declaration(), version)
}
pub(crate) async fn read(
    reader: &mut impl QueryRead,
    flavor: Flavor,
    version: &str,
) -> Result<Vec<ReplicationObservation>> {
    let rows = crate::rows::query(reader, query(flavor, version)).await?;
    let mut keys = std::collections::BTreeSet::new();
    rows.iter()
        .map(|row| {
            let point = observation(row, flavor)?;
            if !keys.insert(point.fact.key()) {
                return Err(invalid());
            }
            Ok(point)
        })
        .collect()
}

pub(crate) fn decode(row: &Rec, flavor: Flavor) -> Result<TelemetryRecord> {
    observation(row, flavor).map(TelemetryRecord::Replication)
}

fn observation(row: &Rec, flavor: Flavor) -> Result<ReplicationObservation> {
    let mut properties = fields::properties(row)?;
    if flavor == Flavor::Mysql && receiver::reports_purged_gtids(row) {
        properties.insert(MysqlPurgedGtids::PROPERTY.into(), MysqlPurgedGtids::SOURCE_ERROR.into());
    }
    let channel = properties.get("channel").cloned().ok_or_else(invalid)?;
    let set = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new(serde_json::to_string(&channel).map_err(|_| invalid())?),
        scope: MeasurementScope::Server,
        properties,
        counters: fields::counters(row)?,
    };
    let fact = ReplicationFact::Native(Box::new(NativeReplicationSample::new(set)?));
    Ok(ReplicationObservation { source: SOURCE.into(), fact })
}
