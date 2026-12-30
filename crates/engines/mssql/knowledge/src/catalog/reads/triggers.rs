//! One bounded native trigger reader for app metadata and background definitions. No trigger body is executed.
use super::capture::{CatalogRecipe, ObjectsOf};
use crate::catalog::capture::CatalogRow;
use crate::catalog::sql::CatalogWindow;
use crate::catalog::triggers::MssqlDmlTrigger;
use crate::row::{NativeRow, RowError, invalid_data};
use crate::session::SqlServerSession;
use culprit_model::{GrammarProfile, Result};
use culprit_protocol::CollectionBudget;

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

pub struct Triggers;
impl CatalogRecipe for Triggers {
    type Layout = ();
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::PARENT_TABLES_AND_VIEWS);
    fn layouts(_: &CollectionBudget) -> Vec<()> {
        vec![()]
    }
    fn query(_: &(), window: CatalogWindow) -> String {
        select_sql(Selection::AllDml(window))
    }
    fn decode(row: &NativeRow, _: &(), _: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Trigger(Box::new(MssqlDmlTrigger::decode(row)?)))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}

#[cfg(test)]
mod tests;
