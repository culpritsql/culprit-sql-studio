//! Current native parent classification is separate from historical originals and table-only index advice.
use super::MssqlIndexSnapshot;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub const MAX_CURRENT_MSSQL_INDEX_ROWS: usize = 10_000;

pub use culprit_mssql_portable::reports::catalog::MssqlIndexParentKind;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlIndexedViewCatalog {
    /// The existing Indexes acquisition owns tables and views together. This is not an independent source read.
    pub source: culprit_model::SourceOutcome,
    /// Retained index rows from the combined population, including table rows. Unknown after source refusal.
    #[serde(deserialize_with = "super::configuration::required_nullable")]
    pub retained_index_rows: Option<u32>,
    /// Only the parent/index prefix. Optional configuration/partition availability remains on each row.
    pub parent_prefix_complete: bool,
    pub indexes: Vec<MssqlIndexSnapshot>,
}
impl MssqlIndexedViewCatalog {
    pub fn is_valid(&self) -> bool {
        self.source.source == crate::read_sources::catalog::INDEXES.id
            && self.retained_index_rows.is_none_or(|rows| rows as usize <= MAX_CURRENT_MSSQL_INDEX_ROWS)
            && self.indexes.len() <= self.retained_index_rows.unwrap_or(0) as usize
            && match self.source.state {
                culprit_model::SourceState::Unavailable | culprit_model::SourceState::NotApplicable => {
                    !self.parent_prefix_complete
                }
                culprit_model::SourceState::Empty => {
                    self.retained_index_rows == Some(0) && self.parent_prefix_complete && self.indexes.is_empty()
                }
                culprit_model::SourceState::Collected => {
                    self.retained_index_rows.is_some_and(|count| count > 0) && self.parent_prefix_complete
                }
                culprit_model::SourceState::Partial => self.retained_index_rows.is_some(),
            }
            && self.indexes.iter().all(|index| index.parent_kind == MssqlIndexParentKind::IndexedView)
            && mssql_index_rows_are_consistent(self.indexes.iter())
    }
}

/// One acquired catalog population cannot contain two keys for one index or contradict its native parent row.
/// This is a point-consistency guard, not a cross-capture incarnation or continuity assertion.
pub fn mssql_index_rows_are_consistent<'a>(indexes: impl IntoIterator<Item = &'a MssqlIndexSnapshot>) -> bool {
    consistent_index_rows(indexes.into_iter().map(|index| (index, None)))
}

pub(in crate::catalog) fn consistent_index_rows<'a>(
    indexes: impl IntoIterator<Item = (&'a MssqlIndexSnapshot, Option<&'a str>)>,
) -> bool {
    let mut keys = BTreeSet::new();
    let mut database = None;
    let mut parents = std::collections::BTreeMap::new();
    indexes.into_iter().all(|(index, observed)| {
        let parent = (
            index.parent_kind,
            &index.parent_object,
            &index.parent_schema,
            &index.parent_name,
            &index.parent_modified_without_offset,
            index.parent_memory_optimized,
        );
        index.is_valid()
            && database
                .replace(index.parent_object.database_id)
                .is_none_or(|before| before == index.parent_object.database_id)
            && index.key().is_ok_and(|key| observed.is_none_or(|claimed| claimed == key) && keys.insert(key))
            && parents.insert(index.parent_object.object_id, parent).is_none_or(|before| before == parent)
    })
}
