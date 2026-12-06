//! One native channel read for the app and export; server-wide channels never become database-specific lag.
#[cfg(test)]
mod tests;
use super::*;
use crate::connect::Flavor;
use culprit_core::telemetry::{TelemetryRecord, mysql_channel_observation};
use culprit_model::native_counters::NativeCounterSet;
use culprit_mysql_knowledge::replication::{ReplicationRow, StatusColumns};
pub(crate) use culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE as SOURCE;
pub(crate) fn query(flavor: Flavor, version: &str) -> &'static str {
    culprit_mysql_knowledge::operations::replication_query(flavor, version)
}
pub(crate) async fn read(reader: &mut impl QueryRead, flavor: Flavor, version: &str) -> Result<Vec<NativeCounterSet>> {
    let rows = crate::rows::query(reader, query(flavor, version)).await?;
    let mut keys = std::collections::BTreeSet::new();
    rows.iter()
        .map(|row| {
            let point = channel(row, flavor)?;
            if !keys.insert(point.key()?) {
                return Err(invalid());
            }
            Ok(point)
        })
        .collect()
}

pub(crate) fn decode(row: &Rec, flavor: Flavor) -> Result<TelemetryRecord> {
    mysql_channel_observation(channel(row, flavor)?).map(TelemetryRecord::Replication)
}

fn channel(row: &Rec, flavor: Flavor) -> Result<NativeCounterSet> {
    ReplicationRow::decode(row, flavor)?.into_counter_set()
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
