//! Bind the optimizer owner's catalog policy to the admitted scan's exact rows and SQL writer.
use super::{IndexStat, QueryStat, Snapshot, Widening, fits_index_filter};
use culprit_model::engine_access::EngineAccess;
use culprit_mssql::optimizer_index_check::CandidateFix;
use culprit_mssql::optimizer_index_fix::{self as owner, CatalogIndex};
use culprit_mssql::optimizer_requests::Candidate;

fn catalog<'a>(snapshot: &'a Snapshot, candidate: &Candidate, linked: &[&QueryStat]) -> Vec<CatalogIndex<'a>> {
    snapshot
        .indexes
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            row.schema.eq_ignore_ascii_case(&candidate.schema) && row.table.eq_ignore_ascii_case(&candidate.table)
        })
        .map(|(row, index)| CatalogIndex {
            row,
            schema: &index.schema,
            table: &index.table,
            name: &index.name,
            keys: index.key_names(),
            include: &index.include,
            filter: index.filter.as_deref(),
            filter_facts: index.filter_facts.as_ref(),
            filter_matches: fits_index_filter(index, linked),
            equality_usable: index.can_seek(&candidate.equality),
            is_disabled: index.is_disabled,
            is_clustered: index.is_clustered,
            is_primary_key: index.is_primary_key,
            is_unique: index.is_unique,
        })
        .collect()
}

pub(crate) fn serving_index<'a>(snapshot: &'a Snapshot, candidate: &Candidate) -> Option<(&'a IndexStat, Vec<String>)> {
    let (row, keys) = owner::serving_index(&catalog(snapshot, candidate, &[]), candidate)?;
    Some((&snapshot.indexes[row], keys))
}

pub(crate) fn fix(
    snapshot: &Snapshot,
    candidate: &Candidate,
    linked: &[&QueryStat],
    access: EngineAccess,
) -> CandidateFix {
    let indexes = catalog(snapshot, candidate, linked);
    owner::choose_candidate_fix(
        &indexes,
        candidate,
        linked.len(),
        |row, include| {
            matches!(super::widen_index_in(snapshot, access, &snapshot.indexes[row], include), Widening::Applicable(_))
        },
        |row, include| super::widen_fix_in(snapshot, access, &snapshot.indexes[row], include),
        |keys, include, summary| {
            super::new_index_fix_in(
                snapshot,
                access,
                (&candidate.schema, &candidate.table),
                keys,
                include,
                linked,
                summary,
            )
        },
    )
}
