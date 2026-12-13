//! Bind the owner-selected remainder to the same native catalog row that proved it.

use super::{Candidate, IndexStat, Snapshot, create_filtered_index_sql_in, widen_fix_in};
use culprit_model::{SuggestedSql, workload::QueryStat};
use culprit_mssql::optimizer_index_check::{FilteredIndex, Remainder, SelectedIndex};

pub(crate) fn selected_index(row: usize, index: &IndexStat) -> SelectedIndex<'_> {
    SelectedIndex {
        row,
        name: &index.name,
        keys: index.key_names(),
        include: &index.include,
        filter: index.filter.as_deref(),
        is_unique: index.is_unique,
        is_primary_key: index.is_primary_key,
    }
}

pub(crate) fn parameterized_filter<'a, P, C, V, W>(
    snapshot: &'a Snapshot,
    candidate: &Candidate,
    linked: &[&QueryStat<P, C, V, W>],
) -> Option<FilteredIndex<'a>> {
    snapshot
        .indexes
        .iter()
        .enumerate()
        .filter(|(_, index)| !index.is_disabled && candidate.shape().targets(&index.schema, &index.table))
        .find_map(|(row, index)| {
            FilteredIndex::for_request(candidate, selected_index(row, index), index.filter_facts.as_ref(), linked)
        })
}

pub(crate) fn remainder_sql(
    source: crate::ResolvedSnapshot<'_>,
    filter: &FilteredIndex<'_>,
    remainder: &Remainder,
) -> Option<SuggestedSql> {
    let snapshot = source.wire();
    let index = snapshot.indexes.get(filter.index.row)?;
    match remainder {
        Remainder::Nothing => None,
        Remainder::Include(columns) => widen_fix_in(source, index, columns).sql,
        Remainder::Index { keys, include } => create_filtered_index_sql_in(
            snapshot,
            &index.schema,
            &index.table,
            keys,
            include,
            index.filter.as_deref()?,
            source.engine().spec(),
        )
        .map(Into::into),
    }
}
