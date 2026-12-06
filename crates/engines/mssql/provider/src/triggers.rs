//! One bounded native trigger reader for app metadata and background definitions. No trigger body is executed.
use crate::read::{NativeRead, Parameter, ReadError, invalid_data};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::triggers::MssqlDmlTrigger;
use culprit_protocol::CollectionStop;

const MAX_APPLICATION_TRIGGERS: usize = 20_000;
pub(crate) use culprit_mssql_knowledge::catalog::sql::TriggerSelection as Selection;
pub(crate) use culprit_mssql_knowledge::catalog::sql::triggers as select_sql;

pub(crate) async fn application(reader: &mut impl NativeRead) -> Result<Vec<MssqlDmlTrigger>> {
    let rows = reader
        .query(
            &select_sql(Selection::ActiveTables),
            vec![Parameter::Integer((MAX_APPLICATION_TRIGGERS + 1) as i64)],
            MAX_APPLICATION_TRIGGERS + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > MAX_APPLICATION_TRIGGERS {
        return Err(CollectionStop::RowLimit.error());
    }
    let triggers = rows.iter().map(|row| MssqlDmlTrigger::decode(row)).collect::<Result<Vec<_>>>()?;
    if triggers.iter().any(|trigger| trigger.disabled || trigger.parent_type != "U") {
        return Err(invalid_data());
    }
    Ok(triggers)
}
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;
