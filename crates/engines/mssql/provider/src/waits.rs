//! Native cumulative waits. Export keeps nonzero native types; app projections choose relevant categories.
use crate::read::{NativeRead, ReadResult, invalid_data};
use culprit_mssql_knowledge::activity::WaitSample;
use std::collections::BTreeSet;

#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::activity::waits::COMPILATION_ADMISSION_WAIT;
pub(crate) use culprit_mssql_knowledge::activity::waits::{
    BENIGN_WAITS, WaitTotals, activity_wait_class, categories, deltas, is_lock_wait_type, mechanism, totals,
    wait_type_category,
};

pub(crate) const MAX_WAIT_TYPES: usize = 4096;

pub(crate) use culprit_mssql_knowledge::activity::WaitScope as Scope;

pub(crate) async fn read<R: NativeRead>(reader: &mut R, scope: Scope, limit: usize) -> ReadResult<Vec<WaitSample>> {
    let pool = matches!(scope, Scope::ElasticPool);
    if pool && limit == 0 {
        return Err(crate::read::ReadError::Stopped(culprit_protocol::CollectionStop::RowLimit));
    }
    let sql = culprit_mssql_knowledge::activity::waits_sql(scope);
    let (parameters, row_limit) = if pool {
        let lookahead = limit.min(MAX_WAIT_TYPES) + 1;
        (vec![crate::read::Parameter::Integer(lookahead as i64)], lookahead)
    } else {
        (vec![], limit)
    };
    let rows = reader.query(&sql, parameters, row_limit).await?;
    if matches!(scope, Scope::ElasticPool) && rows.len() > limit.min(MAX_WAIT_TYPES) {
        return Err(crate::read::ReadError::Stopped(culprit_protocol::CollectionStop::RowLimit));
    }
    let mut seen = BTreeSet::new();
    rows.iter()
        .map(|row| {
            let sample = WaitSample::decode(row, scope)?;
            if !seen.insert(sample.name.clone()) {
                return Err(invalid_data().into());
            }
            Ok(sample)
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests;
