//! Shared SQLOS scheduler evidence, not a count of this database's requests or proven CPU/THREADPOOL causes.
//! Native field availability selects the projection; a failed query never triggers a broader fallback.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-schedulers-transact-sql
pub mod fields;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

use crate::resources::MSSQL_SCHEDULER_OBJECT;
use crate::resources::schedulers::{MAX_MSSQL_SCHEDULERS, MSSQL_SCHEDULER_FIELDS};
use crate::row::invalid_data;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_model::native_counters::NativeCounterSet;
use culprit_protocol::CollectionStop;
use std::collections::BTreeSet;

pub const NATIVE_OBJECT: &str = MSSQL_SCHEDULER_OBJECT;
pub const MAX_SCHEDULERS: usize = MAX_MSSQL_SCHEDULERS;

/// Both interactive and collector owners pass their bounded reader and retain responsibility for close/finish.
/// SQL Server 2022+ needs VIEW SERVER PERFORMANCE STATE; older SQL Server/MI needs VIEW SERVER STATE.
/// Azure SQL permissions vary by service objective; pooled databases require a server-level state reader/admin.
pub async fn read<R: SqlServerSession>(reader: &mut R, limit: usize) -> Result<Vec<NativeCounterSet>> {
    let limit = limit.min(MAX_SCHEDULERS);
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let columns = fields::read(reader).await?;
    let query = select_sql(&columns);
    let rows = reader
        .query(&query, vec![SqlParameter::Integer((limit + 1) as i64)], limit + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    if rows.is_empty() {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let mut samples = rows.iter().map(|row| columns.decode(row)).collect::<Result<Vec<_>>>()?;
    samples.sort_by_key(|sample| sample.identity.id.parse::<i64>().ok());
    let mut identities = BTreeSet::new();
    if samples.iter().any(|sample| !identities.insert(sample.identity.clone())) {
        return Err(invalid_data());
    }
    Ok(samples)
}

/// In no order: this explains a lack of workers or memory, and SQL Server would reserve half a megabyte for the sort.
fn select_sql(columns: &crate::resources::native_fields::NativeFieldLayout) -> String {
    format!("SELECT /* culprit */ TOP (@P1) {} FROM {NATIVE_OBJECT} OPTION(MAXDOP 1)", columns.projection())
}

pub(crate) fn templates() -> [String; 3] {
    use crate::{catalog::reads::native_counter_fields::inventory_sql, resources::native_fields::NativeFieldLayout};
    let [base, complete] = NativeFieldLayout::declared_layouts(NATIVE_OBJECT, MSSQL_SCHEDULER_FIELDS);
    [inventory_sql(NATIVE_OBJECT, MSSQL_SCHEDULER_FIELDS), select_sql(&base), select_sql(&complete)]
}

#[cfg(test)]
mod tests;
