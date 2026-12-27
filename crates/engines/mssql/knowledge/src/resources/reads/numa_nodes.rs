//! Read-only fixed native node populations. No physical-memory, application-data or instrumentation access.
//! https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-nodes-transact-sql
//! https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-memory-nodes-transact-sql
use crate::resources::native_fields::NativeFieldLayout;
use crate::resources::numa_nodes::{MssqlNumaNodeKind, MssqlNumaNodePoint, NumaNodeRead};
use crate::row::invalid_data;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_model::native_counters::NativeCounterSet;
use culprit_protocol::CollectionStop;
use std::collections::BTreeSet;
fn select_sql(kind: MssqlNumaNodeKind, columns: &NativeFieldLayout) -> String {
    format!("SELECT /* culprit */ TOP (@P1) {} FROM {} OPTION(MAXDOP 1)", columns.projection(), kind.object())
}

pub(crate) fn templates() -> Vec<String> {
    use crate::catalog::reads::native_counter_fields::inventory_sql;
    let of_kind = |kind: MssqlNumaNodeKind| {
        let [base, complete] = NativeFieldLayout::declared_layouts(kind.object(), kind.fields());
        [inventory_sql(kind.object(), kind.fields()), select_sql(kind, &base), select_sql(kind, &complete)]
    };
    MssqlNumaNodeKind::ALL.into_iter().flat_map(of_kind).collect()
}

pub async fn read<R: SqlServerSession>(
    reader: &mut R,
    kind: MssqlNumaNodeKind,
    limit: usize,
) -> Result<Vec<NativeCounterSet>> {
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let fields = crate::catalog::reads::native_counter_fields::read(reader, kind.object(), kind.fields()).await?;
    let query = select_sql(kind, &fields);
    let rows = reader
        .query(&query, vec![SqlParameter::Integer((limit + 1) as i64)], limit + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut identities = BTreeSet::new();
    let nodes = rows
        .iter()
        .map(|row| {
            let sample = fields.decode(row)?;
            let point = MssqlNumaNodePoint::from_sample(&sample)?;
            if point.kind() != kind || !identities.insert(sample.identity.clone()) {
                return Err(invalid_data());
            }
            Ok(sample)
        })
        .collect::<Result<Vec<_>>>();
    // This read explains a lack of memory, so the server doesn't reserve any to sort the nodes.
    let mut nodes = nodes?;
    nodes.sort_by_key(|node| node.identity.id.parse::<i16>().ok());
    Ok(nodes)
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
