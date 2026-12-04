//! One native channel read for the app and export; server-wide channels never become database-specific lag.
#[cfg(test)]
mod tests;
use super::*;
use crate::connect::Flavor;
use culprit_core::{MeasurementScope, telemetry::*};
use culprit_mysql_knowledge::replication::{
    CounterUnit as DeclaredUnit, ReplicationCounter, ReplicationRow, StatusColumns,
};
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
    let ReplicationRow { mut properties, counters, source_purged_gtids } =
        ReplicationRow::decode(row, flavor.declaration())?;
    if source_purged_gtids {
        properties.insert(MysqlPurgedGtids::PROPERTY.into(), MysqlPurgedGtids::SOURCE_ERROR.into());
    }
    let channel = properties.get("channel").cloned().ok_or_else(invalid)?;
    let set = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new(serde_json::to_string(&channel).map_err(|_| invalid())?),
        scope: MeasurementScope::Server,
        properties,
        counters: counters.into_iter().map(counter_sample).collect(),
    };
    let fact = ReplicationFact::Native(Box::new(NativeReplicationSample::new(set)?));
    Ok(ReplicationObservation { source: SOURCE.into(), fact })
}

impl StatusColumns for Rec {
    fn has_column(&self, name: &str) -> bool {
        self.has_column(name)
    }

    fn text(&self, name: &str) -> Result<Option<String>> {
        self.native_text(name)
    }

    fn unsigned(&self, name: &str) -> Result<Option<u64>> {
        self.unsigned(name)
    }

    fn bytes(&self, name: &str) -> Option<&[u8]> {
        self.text_bytes(name)
    }
}

fn counter_sample(counter: ReplicationCounter) -> NativeCounterSample {
    let unit = match counter.unit {
        DeclaredUnit::Bytes => CounterUnit::Bytes,
        DeclaredUnit::Count => CounterUnit::Count,
        DeclaredUnit::Seconds => CounterUnit::Seconds,
    };
    let mut sample = NativeCounterSample::gauge(
        &counter.key,
        counter.value.get(),
        unit,
        MeasurementScope::Server,
        SOURCE,
        &counter.native_field,
    );
    if counter.cumulative {
        sample.nature = CounterNature::Cumulative;
    }
    sample
}
