//! Read-only fixed native node populations. No physical-memory, application-data or instrumentation access.
//! https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-nodes-transact-sql
//! https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-memory-nodes-transact-sql
use crate::resources::numa_nodes::{MssqlNumaNodeKind, MssqlNumaNodePoint, NumaNodeRead};
use crate::row::invalid_data;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_model::native_counters::NativeCounterSet;
use culprit_protocol::CollectionStop;
use std::collections::BTreeSet;
pub async fn read<R: SqlServerSession>(
    reader: &mut R,
    kind: MssqlNumaNodeKind,
    limit: usize,
) -> Result<Vec<NativeCounterSet>> {
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let fields = crate::catalog::reads::native_counter_fields::read(reader, kind.object(), kind.fields()).await?;
    let query = format!(
        "SELECT /* culprit */ TOP (@P1) {} FROM {} ORDER BY [{}] OPTION(MAXDOP 1)",
        fields.projection(),
        kind.object(),
        kind.identity_column()
    );
    let rows = reader
        .query(&query, vec![SqlParameter::Integer((limit + 1) as i64)], limit + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut identities = BTreeSet::new();
    rows.iter()
        .map(|row| {
            let sample = fields.decode(row)?;
            let point = MssqlNumaNodePoint::from_sample(&sample)?;
            if point.kind() != kind || !identities.insert(sample.identity.clone()) {
                return Err(invalid_data());
            }
            Ok(sample)
        })
        .collect()
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
