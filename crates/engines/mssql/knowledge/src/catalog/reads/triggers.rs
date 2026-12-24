//! One bounded native trigger reader for app metadata and background definitions. No trigger body is executed.
use crate::catalog::triggers::MssqlDmlTrigger;
use crate::row::invalid_data;
use crate::session::SqlServerSession;
use culprit_model::Result;

pub const MAX_APPLICATION_TRIGGERS: usize = 20_000;
pub use crate::catalog::sql::TriggerSelection as Selection;
pub use crate::catalog::sql::triggers as select_sql;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub async fn application(reader: &mut impl SqlServerSession) -> Result<Vec<MssqlDmlTrigger>> {
    let rows = super::bounded_rows(reader, &select_sql(Selection::ActiveTables), MAX_APPLICATION_TRIGGERS).await?;
    let triggers = rows.iter().map(MssqlDmlTrigger::decode).collect::<Result<Vec<_>>>()?;
    if triggers.iter().any(|trigger| trigger.disabled || trigger.parent_type != "U") {
        return Err(invalid_data());
    }
    Ok(triggers)
}

#[cfg(test)]
mod tests;
