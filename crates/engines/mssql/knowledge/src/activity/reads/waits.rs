//! Native cumulative waits. Export keeps nonzero native types; app projections choose relevant categories.
use crate::activity::WaitSample;
use crate::row::invalid_data;
use crate::session::{ReadResult, SqlServerSession};
use std::collections::BTreeSet;

pub const MAX_WAIT_TYPES: usize = 4096;

pub use crate::activity::WaitScope as Scope;

pub async fn read<R: SqlServerSession>(reader: &mut R, scope: Scope, limit: usize) -> ReadResult<Vec<WaitSample>> {
    let pool = matches!(scope, Scope::ElasticPool);
    if pool && limit == 0 {
        return Err(crate::session::ReadError::Stopped(culprit_protocol::CollectionStop::RowLimit));
    }
    let sql = crate::activity::waits_sql(scope);
    let (parameters, row_limit) = if pool {
        let lookahead = limit.min(MAX_WAIT_TYPES) + 1;
        (vec![crate::sql_parameter::SqlParameter::Integer(lookahead as i64)], lookahead)
    } else {
        (vec![], limit)
    };
    let rows = reader.query(&sql, parameters, row_limit).await?;
    if matches!(scope, Scope::ElasticPool) && rows.len() > limit.min(MAX_WAIT_TYPES) {
        return Err(crate::session::ReadError::Stopped(culprit_protocol::CollectionStop::RowLimit));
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

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
