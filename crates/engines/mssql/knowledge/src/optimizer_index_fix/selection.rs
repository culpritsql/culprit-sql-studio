//! Choose the optimizer request's remedy from a catalog qualified for its exact statement predicates.
use super::{Candidate, CandidateFix, CreateNote, ExactMatch, FixWriter, Has, Remedy, select_remedy, word_remedy};
use crate::index_filter::{captured_equalities, readable_filter};
use crate::optimizer_requests::lower_set;
use culprit_model::{
    Fix,
    catalog::{IndexFilterFacts, missing_index_includes},
};

/// Native applicability and filter observations stay tied to the catalog row selected by the caller.
pub struct CatalogIndex<'a> {
    pub row: usize,
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub keys: Vec<&'a str>,
    pub include: &'a [String],
    pub filter: Option<&'a str>,
    pub filter_facts: Option<&'a IndexFilterFacts>,
    pub filter_matches: bool,
    pub equality_usable: bool,
    pub is_disabled: bool,
    pub is_clustered: bool,
    pub is_primary_key: bool,
    pub is_unique: bool,
}

/// An existing index whose leading keys already match the suggestion: the fix is to widen it (or, disabled, to bring
/// it back), not add another. A filtered index only when every query that `asking` names fits its filter as written
/// (`is_deleted = 0` in the query): widening an index the queries can't use wouldn't help them, and with no query to
/// show, nothing says they can. An enabled index is preferred to a disabled one with the same keys.
fn existing_match<'a>(indexes: &'a [CatalogIndex<'_>], c: &Candidate) -> Option<&'a CatalogIndex<'a>> {
    same_keys_on_table(indexes, c)
        .filter(|i| match i.filter {
            None => true,
            Some(_) => i.filter_matches,
        })
        .min_by_key(|i| i.is_disabled)
}

/// A filtered index that would serve the suggestion but that [`existing_match`] and [`overlapping_index`] passed over,
/// with what it has of it (its keys, or that it leads with tenant_id and account_id): the queries don't ask for only
/// the rows it holds, or Culprit can't show that they do.
fn filtered_bystander<'a>(indexes: &'a [CatalogIndex<'_>], c: &Candidate) -> Option<(&'a CatalogIndex<'a>, Has)> {
    let passed_over = |i: &&CatalogIndex<'_>| i.filter.is_some() && !i.filter_matches;
    if let Some(i) = same_keys_on_table(indexes, c).find(passed_over) {
        return Some((i, Has::Keys));
    }
    indexes.iter().filter(|i| on_table(i, c) && !i.is_disabled).filter(passed_over).find_map(|i| {
        let overlap = overlap(i, c).filter(Overlap::serves)?;
        Some((i, Has::Leads(overlap.seeks)))
    })
}

fn on_table(i: &CatalogIndex<'_>, c: &Candidate) -> bool {
    i.schema.eq_ignore_ascii_case(&c.schema) && i.table.eq_ignore_ascii_case(&c.table)
}

/// What an existing index does for a suggestion: the columns it seeks on (its leading keys that the suggestion's
/// equality columns are, in any order, then its first range column if that comes next), those its filter fixes
/// (`is_deleted = 0`), and those it does neither for, which it checks on the rows it finds: equality columns, and a
/// range column it has no key for after them.
struct Overlap {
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

fn overlap(i: &CatalogIndex<'_>, c: &Candidate) -> Option<Overlap> {
    // More than one range column can't all be sought, or checked as cheaply as one: the request is for its own index.
    if c.equality.is_empty() || c.inequality.len() > 1 || !i.equality_usable {
        return None;
    }
    let asked = |column: &str| c.equality.iter().any(|e| e.eq_ignore_ascii_case(column));
    let keys = i.keys.as_slice();
    let mut seeks: Vec<String> = keys.iter().take_while(|k| asked(k)).map(|k| k.to_string()).collect();
    if seeks.is_empty() {
        return None;
    }
    let filtered: Vec<String> = captured_equalities(i.filter_facts, i.filter)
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
fn lacks_only_the_range<'a>(indexes: &'a [CatalogIndex<'_>], c: &Candidate) -> Option<(&'a CatalogIndex<'a>, Overlap)> {
    indexes
        .iter()
        .filter(|i| on_table(i, c) && !i.is_disabled)
        .filter(|i| i.filter_matches)
        .filter_map(|i| {
            let o = overlap(i, c).filter(|o| o.range_missing && o.missing.len() == 1 && o.serves())?;
            Some((i, o))
        })
        .max_by_key(|(i, o)| (o.seeks.len() + o.filtered.len(), i.filter.is_none(), std::cmp::Reverse(i.keys.len())))
}

/// The enabled index on a request's table that already finds its rows by all of its columns but one
/// ([`Overlap::serves`]), whether or not its queries are shown to fit its filter: the one that seeks on the most,
/// unfiltered first, then the narrowest. Said where there is nothing to create, as what the lookups have meanwhile.
pub fn serving_index(indexes: &[CatalogIndex<'_>], c: &Candidate) -> Option<(usize, Vec<String>)> {
    indexes
        .iter()
        .filter(|i| on_table(i, c) && !i.is_disabled)
        .filter_map(|i| Some((i, overlap(i, c).filter(Overlap::serves)?)))
        .max_by_key(|(i, o)| (o.seeks.len() + o.filtered.len(), i.filter.is_none(), std::cmp::Reverse(i.keys.len())))
        .map(|(index, overlap)| (index.row, overlap.seeks))
}

/// An existing index that already finds a suggestion's rows by all of its equality columns but one ([`Overlap::serves`]),
/// when [`existing_match`] found none with its keys: including the column it lacks, and the suggestion's included
/// columns, serves the queries with one index fewer to maintain than a new one. Only one Culprit can widen without
/// changing what it is (not the clustered index, a primary key or a unique one), and a filtered one only for queries
/// that ask for the rows it holds (matching the admitted statements). The one that seeks on the most, unfiltered first, then the
/// narrowest; with the columns to include.
fn overlapping_index<'a>(
    indexes: &'a [CatalogIndex<'_>],
    c: &Candidate,
) -> Option<(&'a CatalogIndex<'a>, Overlap, Vec<String>)> {
    indexes
        .iter()
        .filter(|i| on_table(i, c) && !i.is_disabled && !i.is_clustered && !i.is_primary_key && !i.is_unique)
        .filter(|i| i.filter_matches)
        .filter_map(|i| {
            // A range the index has no key for is the request's own index: checking it on every row the equality
            // columns find can cost what the range was asked for to spare.
            let overlap = overlap(i, c).filter(|o| o.serves() && !o.range_missing)?;
            let include: Vec<String> = overlap.missing.iter().chain(&c.include).cloned().collect();
            let add = missing_index_includes(&i.keys, i.include, &include);
            (!add.is_empty()).then_some((i, overlap, add))
        })
        .max_by_key(|(i, o, _)| (o.seeks.len() + o.filtered.len(), i.filter.is_none(), std::cmp::Reverse(i.keys.len())))
}

/// The indexes on the suggestion's table whose leading keys are its equality columns (in any order), then its range.
fn same_keys_on_table<'a>(
    indexes: &'a [CatalogIndex<'_>],
    c: &Candidate,
) -> impl Iterator<Item = &'a CatalogIndex<'a>> {
    let keys = c.keys();
    let (schema, table, equality) = (c.schema.clone(), c.table.clone(), c.equality.clone());
    indexes.iter().filter(move |i| {
        let existing = i.keys.as_slice();
        i.schema.eq_ignore_ascii_case(&schema)
            && i.equality_usable
            && i.table.eq_ignore_ascii_case(&table)
            && existing.len() >= keys.len()
            && lower_set(&existing[..equality.len()].iter().map(|s| s.to_string()).collect::<Vec<_>>())
                == lower_set(&equality)
            && keys[equality.len()..].iter().zip(&existing[equality.len()..]).all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

/// Resolve an optimizer request's fix from the admitted catalog. The scan and advisor use the same remedy.
pub fn choose_candidate_fix(
    indexes: &[CatalogIndex<'_>],
    c: &Candidate,
    linked_count: usize,
    can_widen: impl Fn(usize, &[String]) -> bool,
    widen: impl Fn(usize, &[String]) -> Fix,
    create: impl Fn(&[String], &[String], String) -> Fix,
) -> CandidateFix {
    let exact = existing_match(indexes, c).map(|existing| {
        let needs_widen = existing.is_disabled
            || (!missing_index_includes(&existing.keys, existing.include, &c.include).is_empty()
                && !existing.is_clustered);
        if !needs_widen {
            ExactMatch::AlreadyServes(existing)
        } else if can_widen(existing.row, &c.include) {
            ExactMatch::CanWiden(existing)
        } else {
            ExactMatch::CannotWiden(existing)
        }
    });
    let remedy = select_remedy(
        exact,
        || {
            let (index, overlap, add) = overlapping_index(indexes, c)?;
            if can_widen(index.row, &add) {
                Some(Remedy::WidenOverlap { index, seeks: overlap.seeks, missing: overlap.missing, add })
            } else {
                None
            }
        },
        || {
            filtered_bystander(indexes, c).map(|(index, has)| CreateNote::Bystander(index, has)).or_else(|| {
                lacks_only_the_range(indexes, c).map(|(index, overlap)| CreateNote::LacksRange {
                    index,
                    seeks: overlap.seeks,
                    missing: overlap.missing,
                })
            })
        },
    );
    word_remedy(
        c,
        linked_count,
        &remedy,
        FixWriter {
            index_name: |index| index.name,
            index_filter: |index| index.filter,
            widen: |index: &CatalogIndex<'_>, include: &[String]| widen(index.row, include),
            create,
            read_filter: readable_filter,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filtered_index_can_prevent_new_sql_only_with_matching_statement_evidence() {
        let candidate = Candidate {
            schema: "dbo".into(),
            table: "invoice".into(),
            equality: vec!["tenant_id".into()],
            inequality: vec![],
            include: vec![],
            seeks: 0.0,
            scans: 0.0,
            weight: 0.0,
            impact_pct: 0.0,
            query_hashes: vec![],
            requests: vec![],
        };
        let unavailable = |_: usize, _: &[String]| panic!("no widening is needed for exact keys");
        let mut indexes = [CatalogIndex {
            row: 3,
            schema: "dbo",
            table: "invoice",
            name: "ix_active_tenant",
            keys: vec!["tenant_id"],
            include: &[],
            filter: Some("archived = 0"),
            filter_facts: None,
            filter_matches: true,
            equality_usable: true,
            is_disabled: false,
            is_clustered: false,
            is_primary_key: false,
            is_unique: false,
        }];
        let create = |_: &[String], _: &[String], summary: String| Fix { summary, sql: None, cost: None };
        let matched = choose_candidate_fix(&indexes, &candidate, 1, |_, _| false, unavailable, create);
        assert_eq!(matched.widens.as_deref(), Some("ix_active_tenant"));
        assert!(matched.fix.sql.is_none());
        indexes[0].filter_matches = false;
        let unknown = choose_candidate_fix(&indexes, &candidate, 1, |_, _| false, unavailable, create);
        assert!(unknown.widens.is_none());
        assert!(unknown.fix.summary.contains("ix_active_tenant"));
    }
}
