//! Observe the supported layout on the same connection before streaming and at EOF.
use crate::read::{NativeRead, ReadError, invalid_data};
#[cfg(test)]
use crate::value::Rec;
use culprit_model::Result;
#[cfg(test)]
use culprit_mssql_knowledge::resources::hyperscale_log_components::COMPONENTS;
use culprit_mssql_knowledge::resources::hyperscale_log_components::{LAYOUT, Layout};
use culprit_protocol::CollectionBudget;
#[cfg(test)]
pub(super) const STANDALONE_QUERY_COUNT: u32 = 8;

pub(super) fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    culprit_mssql_knowledge::resources::hyperscale_log_components::bounded_budget(
        caller,
        crate::read::ReadSession::SESSION_SETUP_QUERIES,
    )
}

pub(super) async fn read_layout(reader: &mut impl NativeRead) -> Result<Layout> {
    let rows = reader.query(LAYOUT, vec![], 1).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    Layout::decode(row)
}

#[cfg(test)]
pub(super) mod tests;
