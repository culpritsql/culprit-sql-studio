//! Missing-index candidate merging, existing index overlap/widening analysis, table size/history checks, and INCLUDE
//! trimming shared by the `missing-index` check and the index advisor.

use super::*;
use culprit_mssql::optimizer_index_check::CandidateFix;
use culprit_mssql::optimizer_index_fix::{CreateNote, ExactMatch, FixWriter, Has, Remedy, select_remedy, word_remedy};

pub use culprit_mssql::optimizer_requests::Candidate;

#[cfg(test)]
pub(crate) fn merge_candidates(snapshot: &Snapshot) -> Vec<Candidate> {
    merge_candidates_in(snapshot, snapshot.server.engine.clone())
}

pub(crate) fn admitted_requests(snapshot: &Snapshot, engine: EngineId) -> impl Iterator<Item = &MissingIndex> {
    snapshot
        .missing_indexes
        .iter()
        .filter(move |request| permits_table_index_advice_in(snapshot, engine.clone(), &request.schema, &request.table))
}

pub(crate) fn merge_candidates_in(snapshot: &Snapshot, engine: EngineId) -> Vec<Candidate> {
    culprit_mssql::optimizer_requests::merge_candidates(admitted_requests(snapshot, engine))
}

/// An existing index whose leading keys already match the suggestion: the fix is to widen it (or, disabled, to bring
/// it back), not add another. A filtered index only when every query that `asking` names fits its filter as written
/// (`is_deleted = 0` in the query): widening an index the queries can't use wouldn't help them, and with no query to
/// show, nothing says they can. An enabled index is preferred to a disabled one with the same keys.
pub(crate) fn existing_match<'a>(
    snapshot: &'a Snapshot,
    c: &Candidate,
    asking: &[&QueryStat],
) -> Option<&'a IndexStat> {
    same_keys_on_table(snapshot, c)
        .filter(|i| match i.filter.as_deref() {
            None => true,
            Some(_) => fits_index_filter(i, asking),
        })
        .min_by_key(|i| i.is_disabled)
}

/// A filtered index that would serve the suggestion but that [`existing_match`] and [`overlapping_index`] passed over,
/// with what it has of it (its keys, or that it leads with tenant_id and account_id): the queries don't ask for only
/// the rows it holds, or Culprit can't show that they do.
pub(super) fn filtered_bystander<'a>(
    snapshot: &'a Snapshot,
    c: &Candidate,
    asking: &[&QueryStat],
) -> Option<(&'a IndexStat, Has)> {
    let passed_over = |i: &&IndexStat| i.filter.is_some() && !fits_index_filter(i, asking);
    if let Some(i) = same_keys_on_table(snapshot, c).find(passed_over) {
        return Some((i, Has::Keys));
    }
    snapshot.indexes.iter().filter(|i| on_table(i, c) && !i.is_disabled).filter(passed_over).find_map(|i| {
        let overlap = overlap(i, c).filter(Overlap::serves)?;
        Some((i, Has::Leads(overlap.seeks)))
    })
}

fn on_table(i: &IndexStat, c: &Candidate) -> bool {
    i.schema.eq_ignore_ascii_case(&c.schema) && i.table.eq_ignore_ascii_case(&c.table)
}

/// What an existing index does for a suggestion: the columns it seeks on (its leading keys that the suggestion's
/// equality columns are, in any order, then its first range column if that comes next), those its filter fixes
/// (`is_deleted = 0`), and those it does neither for, which it checks on the rows it finds: equality columns, and a
/// range column it has no key for after them.
pub(crate) struct Overlap {
    seeks: Vec<String>,
    filtered: Vec<String>,
    missing: Vec<String>,
    /// The request's range column is among `missing`: the index has no key for it after the equality columns.
    range_missing: bool,
}

impl Overlap {
    /// It finds the suggestion's rows by all of its columns but at most one, and by at least two: what's left is
    /// checked on the rows it finds, which costs little once it narrows by the rest. A seek on one of several columns
    /// may read many rows the others reject; that is what the optimizer asked about.
    fn serves(&self) -> bool {
        self.seeks.len() + self.filtered.len() >= 2 && self.missing.len() <= 1
    }
}

fn overlap(i: &IndexStat, c: &Candidate) -> Option<Overlap> {
    // More than one range column can't all be sought, or checked as cheaply as one: the request is for its own index.
    if c.equality.is_empty() || c.inequality.len() > 1 || !i.can_seek(&c.equality) {
        return None;
    }
    let asked = |column: &str| c.equality.iter().any(|e| e.eq_ignore_ascii_case(column));
    let keys = i.key_names();
    let mut seeks: Vec<String> = keys.iter().take_while(|k| asked(k)).map(|k| k.to_string()).collect();
    if seeks.is_empty() {
        return None;
    }
    let filtered: Vec<String> = index_filter_equalities(i)
        .unwrap_or_default()
        .into_iter()
        .map(|(column, _)| column)
        .filter(|column| asked(column) && !seeks.iter().any(|s| s.eq_ignore_ascii_case(column)))
        .collect();
    let mut missing: Vec<String> = c
        .equality
        .iter()
        .filter(|e| !seeks.iter().chain(&filtered).any(|s| s.eq_ignore_ascii_case(e)))
        .cloned()
        .collect();
    // The range: sought when it is the key right after every equality column, otherwise checked on the rows found.
    let mut range_missing = false;
    if let Some(range) = c.inequality.first() {
        let next = keys.get(seeks.len()).filter(|k| missing.is_empty() && k.eq_ignore_ascii_case(range));
        match next {
            Some(_) => seeks.push(range.clone()),
            None => {
                missing.push(range.clone());
                range_missing = true;
            }
        }
    }
    Some(Overlap { seeks, filtered, missing, range_missing })
}

/// An existing index that finds a request's rows by every one of its equality columns (its keys and its filter) but
/// has no key for its range, when the request is for an index of its own: the new index seeks the range as well. One a
/// query can use (unfiltered, or its filter as the queries write it); the one that seeks on the most.
fn lacks_only_the_range<'a>(
    snapshot: &'a Snapshot,
    c: &Candidate,
    asking: &[&QueryStat],
) -> Option<(&'a IndexStat, Overlap)> {
    snapshot
        .indexes
        .iter()
        .filter(|i| on_table(i, c) && !i.is_disabled)
        .filter(|i| fits_index_filter(i, asking))
        .filter_map(|i| {
            let o = overlap(i, c).filter(|o| o.range_missing && o.missing.len() == 1 && o.serves())?;
            Some((i, o))
        })
        .max_by_key(|(i, o)| (o.seeks.len() + o.filtered.len(), i.filter.is_none(), std::cmp::Reverse(i.columns.len())))
}

/// The enabled index on a request's table that already finds its rows by all of its columns but one
/// ([`Overlap::serves`]), whether or not its queries are shown to fit its filter: the one that seeks on the most,
/// unfiltered first, then the narrowest. Said where there is nothing to create, as what the lookups have meanwhile.
pub(super) fn serving_index<'a>(snapshot: &'a Snapshot, c: &Candidate) -> Option<(&'a IndexStat, Overlap)> {
    snapshot
        .indexes
        .iter()
        .filter(|i| on_table(i, c) && !i.is_disabled)
        .filter_map(|i| Some((i, overlap(i, c).filter(Overlap::serves)?)))
        .max_by_key(|(i, o)| (o.seeks.len() + o.filtered.len(), i.filter.is_none(), std::cmp::Reverse(i.columns.len())))
}

/// An existing index that already finds a suggestion's rows by all of its equality columns but one ([`Overlap::serves`]),
/// when [`existing_match`] found none with its keys: including the column it lacks, and the suggestion's included
/// columns, serves the queries with one index fewer to maintain than a new one. Only one Culprit can widen without
/// changing what it is (not the clustered index, a primary key or a unique one), and a filtered one only for queries
/// that ask for the rows it holds ([`fits_index_filter`]). The one that seeks on the most, unfiltered first, then the
/// narrowest; with the columns to include.
fn overlapping_index<'a>(
    snapshot: &'a Snapshot,
    c: &Candidate,
    asking: &[&QueryStat],
) -> Option<(&'a IndexStat, Overlap, Vec<String>)> {
    snapshot
        .indexes
        .iter()
        .filter(|i| on_table(i, c) && !i.is_disabled && !i.is_clustered && !i.is_primary_key && !i.is_unique)
        .filter(|i| fits_index_filter(i, asking))
        .filter_map(|i| {
            // A range the index has no key for is the request's own index: checking it on every row the equality
            // columns find can cost what the range was asked for to spare.
            let overlap = overlap(i, c).filter(|o| o.serves() && !o.range_missing)?;
            let include: Vec<String> = overlap.missing.iter().chain(&c.include).cloned().collect();
            let add = i.missing_includes(&include);
            (!add.is_empty()).then_some((i, overlap, add))
        })
        .max_by_key(|(i, o, _)| {
            (o.seeks.len() + o.filtered.len(), i.filter.is_none(), std::cmp::Reverse(i.columns.len()))
        })
}

/// The indexes on the suggestion's table whose leading keys are its equality columns (in any order), then its range.
pub(super) fn same_keys_on_table<'a>(snapshot: &'a Snapshot, c: &Candidate) -> impl Iterator<Item = &'a IndexStat> {
    let keys = c.keys();
    let (schema, table, equality) = (c.schema.clone(), c.table.clone(), c.equality.clone());
    snapshot.indexes.iter().filter(move |i| {
        let existing = i.key_names();
        i.schema.eq_ignore_ascii_case(&schema)
            && i.can_seek(&equality)
            && i.table.eq_ignore_ascii_case(&table)
            && existing.len() >= keys.len()
            && lower_set(&existing[..equality.len()].iter().map(|s| s.to_string()).collect::<Vec<_>>())
                == lower_set(&equality)
            && keys[equality.len()..].iter().zip(&existing[equality.len()..]).all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

pub(super) fn index_filter_equalities(index: &IndexStat) -> Option<Vec<(String, String)>> {
    match &index.filter_facts {
        Some(facts) => facts.equalities.clone(),
        None => index.filter.as_deref().and_then(filter_equalities),
    }
}

/// A filter as people read it: "is_deleted = 0", or the definition without its brackets.
pub(crate) fn readable_filter(filter: &str) -> String {
    match filter_equalities(filter) {
        Some(conditions) => {
            format::list(&conditions.iter().map(|(column, value)| format!("{column} = {value}")).collect::<Vec<_>>())
        }
        None => {
            let plain: String = filter.chars().filter(|c| !matches!(c, '[' | ']')).collect();
            plain.strip_prefix('(').and_then(|p| p.strip_suffix(')')).unwrap_or(&plain).to_string()
        }
    }
}

/// Resolve an optimizer request's fix from the admitted catalog. The scan and advisor use the same remedy.
pub(crate) fn choose_candidate_fix(
    snapshot: &Snapshot,
    c: &Candidate,
    linked: &[&QueryStat],
    access: crate::EngineAccess,
) -> CandidateFix {
    let exact = existing_match(snapshot, c, linked).map(|existing| {
        let needs_widen =
            existing.is_disabled || (!existing.missing_includes(&c.include).is_empty() && !existing.is_clustered);
        if !needs_widen {
            ExactMatch::AlreadyServes(existing)
        } else if matches!(widen_index_in(snapshot, access, existing, &c.include), Widening::Applicable(_)) {
            ExactMatch::CanWiden(existing)
        } else {
            ExactMatch::CannotWiden(existing)
        }
    });
    let remedy = select_remedy(
        exact,
        || {
            let (index, overlap, add) = overlapping_index(snapshot, c, linked)?;
            if matches!(widen_index_in(snapshot, access, index, &add), Widening::Applicable(_)) {
                Some(Remedy::WidenOverlap { index, seeks: overlap.seeks, missing: overlap.missing, add })
            } else {
                None
            }
        },
        || {
            filtered_bystander(snapshot, c, linked).map(|(index, has)| CreateNote::Bystander(index, has)).or_else(
                || {
                    lacks_only_the_range(snapshot, c, linked).map(|(index, overlap)| CreateNote::LacksRange {
                        index,
                        seeks: overlap.seeks,
                        missing: overlap.missing,
                    })
                },
            )
        },
    );
    word_remedy(
        c,
        linked.len(),
        &remedy,
        FixWriter {
            index_name: |index| index.name.as_str(),
            index_filter: |index| index.filter.as_deref(),
            widen: |index, include| widen_fix_in(snapshot, access, index, include),
            create: |keys, include, summary| {
                new_index_fix_in(snapshot, access, (&c.schema, &c.table), keys, include, linked, summary)
            },
            read_filter: readable_filter,
        },
    )
}

/// Tables of this many rows or more: reading one in full where a seek would do costs something (`plan::SCAN_ROWS`, the
/// bar a plan's note on a whole-table read uses too).
pub(crate) use crate::plan::SCAN_ROWS;

/// Link only plans admitted at the same boundary as the rest of the check.
pub(crate) fn asking_queries<'a>(
    queries: &'a [QueryStat],
    candidate: &Candidate,
    plans: Option<crate::CheckPlans<'_>>,
) -> Vec<&'a QueryStat> {
    candidate.linked_queries(
        queries,
        |query| &query.id,
        |query| query.query_hash.as_deref(),
        |query| Some(check_query_plan(query, plans)?.wire().index_hints.as_slice()),
    )
}
