//! Native foreign keys retain ordered column identities and flags before projection into app relationships.
use super::capture::{CatalogRecipe, ObjectsOf};
use crate::catalog::capture::CatalogRow;
use crate::catalog::foreign_keys::MssqlForeignKey;
use crate::catalog::sql::{CatalogWindow, foreign_key_window};
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::{GrammarProfile, Result, catalog::ForeignKey};
use culprit_protocol::CollectionBudget;

const MAX_APPLICATION_KEYS: usize = 10_000;

pub use crate::catalog::sql::foreign_keys as select_sql;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub async fn application<R: SqlServerSession>(reader: &mut R) -> Result<Vec<ForeignKey>> {
    let rows = super::bounded_rows(reader, &select_sql(), MAX_APPLICATION_KEYS).await?;
    rows.iter().map(|row| MssqlForeignKey::decode(row).map(MssqlForeignKey::into_foreign_key)).collect()
}

pub struct ForeignKeys;
impl CatalogRecipe for ForeignKeys {
    type Layout = ();
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::PARENT_TABLES);
    fn layouts(_: &CollectionBudget) -> Vec<()> {
        vec![()]
    }
    fn query(_: &(), window: CatalogWindow) -> String {
        foreign_key_window(window)
    }
    fn decode(row: &NativeRow, _: &(), _: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::ForeignKey(Box::new(MssqlForeignKey::decode(row)?)))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}

#[cfg(test)]
mod tests;
