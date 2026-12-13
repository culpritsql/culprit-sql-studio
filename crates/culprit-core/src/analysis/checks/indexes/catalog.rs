//! Bind portable catalog decisions to the scan's exact rows and admitted SQL writer.
use super::{IndexStat, QueryStat, Snapshot, Widening};
use crate::analysis::support::index_filter_evidence;
use culprit_check_kit::index_remedy::{self, CatalogIndex, IndexFix, IndexShape};
use culprit_model::engine_access::EngineAccess;

fn catalog<'a>(
    snapshot: &'a Snapshot,
    shape: IndexShape<'_>,
    linked: &[&QueryStat],
    access: EngineAccess,
) -> Vec<CatalogIndex<'a>> {
    snapshot
        .indexes
        .iter()
        .enumerate()
        .filter(|(_, row)| shape.targets(&row.schema, &row.table))
        .map(|(row, index)| CatalogIndex {
            row,
            schema: &index.schema,
            table: &index.table,
            name: &index.name,
            keys: index.key_names(),
            include: &index.include,
            filter: index_filter_evidence(access.grammar(), index, linked),
            equality_usable: index.can_seek(shape.equality),
            is_disabled: index.is_disabled,
            is_clustered: index.is_clustered,
            is_primary_key: index.is_primary_key,
            is_unique: index.is_unique,
        })
        .collect()
}

pub(crate) fn serving_index<'a>(
    snapshot: &'a Snapshot,
    shape: IndexShape<'_>,
    access: EngineAccess,
) -> Option<(&'a IndexStat, Vec<String>)> {
    let (row, keys) = index_remedy::serving_index(&catalog(snapshot, shape, &[], access), shape)?;
    Some((&snapshot.indexes[row], keys))
}

pub(crate) fn fix(snapshot: &Snapshot, shape: IndexShape<'_>, linked: &[&QueryStat], access: EngineAccess) -> IndexFix {
    let indexes = catalog(snapshot, shape, linked, access);
    index_remedy::choose_fix(
        &indexes,
        shape,
        linked.len(),
        |row, include| {
            matches!(super::widen_index_in(snapshot, access, &snapshot.indexes[row], include), Widening::Applicable(_))
        },
        |row, include| super::widen_fix_in(snapshot, access, &snapshot.indexes[row], include),
        |keys, include, summary| {
            super::new_index_fix_in(snapshot, access, (shape.schema, shape.table), keys, include, linked, summary)
        },
    )
}
