//! One native channel read for the app and export; server-wide channels never become database-specific lag.
#[cfg(test)]
mod tests;
use super::*;
use crate::reads::Flavor;
use crate::replication::ReplicationRow;
pub use crate::replication_trends::CHANNEL_SOURCE as SOURCE;
use culprit_model::native_counters::NativeCounterSet;
pub fn query(flavor: Flavor, version: &str) -> &'static str {
    crate::operations::replication_query(flavor, version)
}
pub async fn read(reader: &mut impl QueryRead, flavor: Flavor, version: &str) -> Result<Vec<NativeCounterSet>> {
    let rows = crate::reads::session::query(reader, query(flavor, version)).await?;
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

pub fn channel(row: &Rec, flavor: Flavor) -> Result<NativeCounterSet> {
    ReplicationRow::decode(row, flavor)?.into_counter_set()
}
