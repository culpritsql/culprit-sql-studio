//! Match an access shape against the catalog and its statement evidence.
use super::{CreateNote, ExistingIndexAdvice, FilterEvidence, Has, IndexFix, IndexShape, Remedy, word_remedy};
use culprit_model::{
    Fix, IndexState,
    catalog::{IndexStat, missing_index_includes},
};

/// Native applicability and filter observations stay tied to the catalog row selected by the caller.
pub struct CatalogIndex<'a> {
    pub(super) row: usize,
    pub(super) definition: &'a IndexStat,
    keys: Vec<&'a str>,
    pub(super) filter: FilterEvidence,
    equality_usable: bool,
}

impl<'a> CatalogIndex<'a> {
    pub fn from_observation(
        row: usize,
        definition: &'a IndexStat,
        equality_usable: bool,
        grammar: &culprit_model::GrammarProfile,
        asking: &[(&str, &str)],
    ) -> Self {
        Self {
            row,
            definition,
            keys: definition.key_names(),
            equality_usable,
            filter: FilterEvidence::from_queries(
                grammar,
                &definition.table,
                definition.filter.as_deref(),
                definition.filter_facts.as_ref(),
                asking,
            ),
        }
    }

    fn concerns(&self, shape: IndexShape<'_>) -> bool {
        shape.targets(&self.definition.schema, &self.definition.table)
    }

    fn has_keys(&self, shape: IndexShape<'_>) -> bool {
        self.concerns(shape) && self.equality_usable && shape.matches_prefix(&self.keys)
    }

    /// Whether a query can use it now. One that is still being built comes later, if its build ends well.
    fn is_ready(&self) -> bool {
        !self.definition.is_disabled && !self.definition.is_unfinished()
    }

    fn needs_change(&self, include: &[String]) -> bool {
        self.definition.is_disabled
            || (!self.definition.is_clustered
                && !missing_index_includes(&self.keys, &self.definition.include, include).is_empty())
    }
}

/// An existing index whose leading keys already match the suggestion: the fix is to widen it (or, disabled, to bring
/// it back), not add another. A filtered index only when every query that `asking` names fits its filter as written
/// (`is_deleted = 0` in the query): widening an index the queries can't use wouldn't help them, and with no query to
/// show, nothing says they can. Of those with the same keys, one that queries can use now comes first, then one that is
/// being built, then a disabled one.
fn existing_match<'a>(indexes: &'a [CatalogIndex<'_>], shape: IndexShape<'_>) -> Option<&'a CatalogIndex<'a>> {
    let last = |i: &&CatalogIndex<'_>| (i.definition.is_disabled, i.definition.is_unfinished());
    indexes.iter().filter(|i| i.has_keys(shape)).filter(|i| i.filter.applies()).min_by_key(last)
}

/// A filtered index that would serve the suggestion but that [`existing_match`] and [`overlapping_index`] passed over,
/// with what it has of it (its keys, or that it leads with tenant_id and account_id): the queries don't ask for only
/// the rows it holds, or Culprit can't show that they do.
fn filtered_bystander<'a>(
    indexes: &'a [CatalogIndex<'_>],
    shape: IndexShape<'_>,
) -> Option<(&'a CatalogIndex<'a>, Has)> {
    let passed_over = |i: &&CatalogIndex<'_>| !i.filter.applies();
    if let Some(i) = indexes.iter().filter(|i| i.has_keys(shape)).find(passed_over) {
        return Some((i, Has::Keys));
    }
    indexes.iter().filter(|i| i.concerns(shape) && i.is_ready()).filter(passed_over).find_map(|i| {
        let overlap = overlap(i, shape).filter(Overlap::serves)?;
        Some((i, Has::Leads(overlap.seeks)))
    })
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
        self.matched_columns() >= 2 && self.missing.len() <= 1
    }

    fn matched_columns(&self) -> usize {
        self.seeks.len() + self.filtered.len()
    }

    /// Prefer the most usable leading columns, then an unfiltered index, then the narrowest.
    fn preference(&self, index: &CatalogIndex<'_>) -> (usize, bool, std::cmp::Reverse<usize>) {
        (self.matched_columns(), index.filter.predicate.is_none(), std::cmp::Reverse(index.keys.len()))
    }
}

fn overlap(i: &CatalogIndex<'_>, shape: IndexShape<'_>) -> Option<Overlap> {
    // More than one range column can't all be sought, or checked as cheaply as one: the request is for its own index.
    if shape.equality.is_empty() || shape.inequality.len() > 1 || !i.equality_usable {
        return None;
    }
    let asked = |column: &str| shape.equality.iter().any(|e| e.eq_ignore_ascii_case(column));
    let keys = i.keys.as_slice();
    let mut seeks: Vec<String> = keys.iter().take_while(|k| asked(k)).map(|k| k.to_string()).collect();
    if seeks.is_empty() {
        return None;
    }
    let filtered: Vec<String> = i
        .filter
        .fixed_columns
        .iter()
        .filter(|column| asked(column) && !seeks.iter().any(|s| s.eq_ignore_ascii_case(column)))
        .cloned()
        .collect();
    let mut missing: Vec<String> = shape
        .equality
        .iter()
        .filter(|e| !seeks.iter().chain(&filtered).any(|s| s.eq_ignore_ascii_case(e)))
        .cloned()
        .collect();
    // The range: sought when it is the key right after every equality column, otherwise checked on the rows found.
    let mut range_missing = false;
    if let Some(range) = shape.inequality.first() {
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
    indexes: &'a [CatalogIndex<'_>],
    shape: IndexShape<'_>,
) -> Option<(&'a CatalogIndex<'a>, Overlap)> {
    indexes
        .iter()
        .filter(|i| i.concerns(shape) && i.is_ready())
        .filter(|i| i.filter.applies())
        .filter_map(|i| {
            let o = overlap(i, shape).filter(|o| o.range_missing && o.missing.len() == 1 && o.serves())?;
            Some((i, o))
        })
        .max_by_key(|(i, o)| o.preference(i))
}

/// The usable index on a request's table that already finds its rows by all of its columns but one
/// ([`Overlap::serves`]), whether or not its queries are shown to fit its filter: the one that seeks on the most,
/// unfiltered first, then the narrowest. Said where there is nothing to create, as what the lookups have meanwhile.
pub fn serving_index(indexes: &[CatalogIndex<'_>], shape: IndexShape<'_>) -> Option<(usize, Vec<String>)> {
    indexes
        .iter()
        .filter(|i| i.concerns(shape) && i.is_ready())
        .filter_map(|i| Some((i, overlap(i, shape).filter(Overlap::serves)?)))
        .max_by_key(|(i, o)| o.preference(i))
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
    shape: IndexShape<'_>,
) -> Option<(&'a CatalogIndex<'a>, Overlap, Vec<String>)> {
    indexes
        .iter()
        .filter(|i| {
            i.concerns(shape)
                && i.is_ready()
                && !i.definition.is_clustered
                && !i.definition.is_primary_key
                && !i.definition.is_unique
        })
        .filter(|i| i.filter.applies())
        .filter_map(|i| {
            // A range the index has no key for is the request's own index: checking it on every row the equality
            // columns find can cost what the range was asked for to spare.
            let overlap = overlap(i, shape).filter(|o| o.serves() && !o.range_missing)?;
            let include: Vec<String> = overlap.missing.iter().chain(shape.include).cloned().collect();
            let add = missing_index_includes(&i.keys, &i.definition.include, &include);
            (!add.is_empty()).then_some((i, overlap, add))
        })
        .max_by_key(|(i, o, _)| o.preference(i))
}

/// Choose one permitted change for the recorded definition. A refusal on an exact
/// key match explains the create path. It must not trigger another attempt to widen.
pub fn choose_fix(
    indexes: &[CatalogIndex<'_>],
    shape: IndexShape<'_>,
    linked_count: usize,
    assess: impl FnOnce(&IndexStat, &[String]) -> ExistingIndexAdvice,
    create: impl FnOnce(&[String], &[String], String) -> Fix,
) -> IndexFix {
    let propose_index = |refused| {
        let note =
            filtered_bystander(indexes, shape).map(|(index, has)| CreateNote::Bystander(index, has)).or_else(|| {
                lacks_only_the_range(indexes, shape).map(|(index, overlap)| CreateNote::LacksRange {
                    index,
                    seeks: overlap.seeks,
                    missing: overlap.missing,
                })
            });
        Remedy::Create { refused, note }
    };
    let remedy = if let Some(index) = existing_match(indexes, shape) {
        if index.definition.state == Some(IndexState::Building) {
            Remedy::Building(index)
        } else if index.needs_change(shape.include) {
            match assess(index.definition, shape.include) {
                ExistingIndexAdvice::Applicable(fix) => Remedy::Widen(index, fix),
                ExistingIndexAdvice::Refused(reason) => propose_index(Some(reason)),
            }
        } else {
            Remedy::Starts(index)
        }
    } else if let Some((index, overlap, add)) = overlapping_index(indexes, shape) {
        match assess(index.definition, &add) {
            ExistingIndexAdvice::Applicable(fix) => {
                Remedy::WidenOverlap { index, seeks: overlap.seeks, missing: overlap.missing, add, fix }
            }
            ExistingIndexAdvice::Refused(_) => propose_index(None),
        }
    } else {
        propose_index(None)
    };
    word_remedy(shape, linked_count, remedy, create)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whoever creates or changes an index beside a build of the same keys ends with two of them, or waits for it.
    #[test]
    fn an_index_that_is_being_built_is_neither_repeated_nor_widened() {
        let grammar = crate::test_support::profile::engine().grammar();
        let keys = |columns: &[&str]| columns.iter().map(|column| (*column).to_owned()).collect::<Vec<_>>();
        let (exact, wider) = (keys(&["tenant", "day"]), keys(&["tenant", "day", "state"]));
        let shape = |equality| IndexShape { schema: "dbo", table: "invoice", equality, inequality: &[], include: &[] };
        let built = |state| {
            let mut index = crate::index_remedy::test_index("by_day", &["tenant", "day"], None);
            index.state = state;
            index
        };
        let choose = |indexes: &[&IndexStat], shape| {
            let row = |(at, index)| CatalogIndex::from_observation(at, index, true, grammar, &[]);
            let indexes: Vec<_> = indexes.iter().copied().enumerate().map(row).collect();
            let served = serving_index(&indexes, shape).is_some();
            let widen = |_: &IndexStat, _: &[String]| {
                ExistingIndexAdvice::Applicable(Fix { summary: "Widen it.".into(), sql: None, cost: None })
            };
            let create = |_: &[String], _: &[String], summary| Fix { summary, sql: None, cost: None };
            (served, choose_fix(&indexes, shape, 1, widen, create))
        };
        let (ready, building) = (built(None), built(Some(IndexState::Building)));

        let (served, fix) = choose(&[&building], shape(&exact));
        assert!(!served, "no query can use it yet");
        assert_eq!(fix.widens.as_deref(), Some("by_day"));
        assert_eq!(fix.fix.summary, culprit_model::t!("check.missing_index.fix.building", index = "by_day"));
        let (served, fix) = choose(&[&building, &ready], shape(&exact));
        assert!(served && fix.fix.summary.contains("already starts"), "{}", fix.fix.summary);

        assert_eq!(choose(&[&ready], shape(&wider)).1.widens.as_deref(), Some("by_day"));
        assert_eq!(choose(&[&building], shape(&wider)).1.widens, None);
    }

    #[test]
    fn only_a_ready_index_on_the_target_can_explain_a_partial_match() {
        let grammar = crate::test_support::profile::engine().grammar();
        let shape = IndexShape {
            schema: "dbo",
            table: "invoice",
            equality: &["tenant".into(), "region".into()],
            inequality: &["day".into()],
            include: &[],
        };
        let matches = |table: &str, state| {
            let index = |filter| {
                let mut index = crate::index_remedy::test_index("by_region", &["tenant", "region"], filter);
                index.state = state;
                index.table = table.into();
                index
            };
            let regular = index(None);
            let filtered = index(Some("active = 1"));
            let indexes = [
                CatalogIndex::from_observation(0, &regular, true, grammar, &[]),
                CatalogIndex::from_observation(1, &filtered, true, grammar, &[]),
            ];
            let usable = lacks_only_the_range(&indexes, shape).map(|(index, _)| index.row);
            let passed_over = filtered_bystander(&indexes, shape).map(|(index, _)| index.row);
            (usable, passed_over)
        };
        assert_eq!(matches("invoice", None), (Some(0), Some(1)));
        assert_eq!(matches("other", None), (None, None));
        assert_eq!(matches("invoice", Some(IndexState::Building)), (None, None));
    }

    #[test]
    fn a_filtered_index_can_prevent_new_sql_only_with_matching_statement_evidence() {
        let shape = IndexShape {
            schema: "dbo",
            table: "invoice",
            equality: &["tenant_id".into()],
            inequality: &[],
            include: &[],
        };
        let unavailable = |_: &IndexStat, _: &[String]| panic!("no widening is needed for exact keys");
        let index = crate::index_remedy::test_index("ix_active_tenant", &["tenant_id"], Some("archived = 0"));
        let mut indexes = [CatalogIndex {
            row: 3,
            definition: &index,
            keys: index.key_names(),
            filter: FilterEvidence {
                predicate: Some(crate::index_remedy::FilterPredicate {
                    description: "archived = 0".into(),
                    applies: true,
                }),
                fixed_columns: vec!["archived".into()],
            },
            equality_usable: true,
        }];
        let create = |_: &[String], _: &[String], summary: String| Fix { summary, sql: None, cost: None };
        let matched = choose_fix(&indexes, shape, 1, unavailable, create);
        assert_eq!(matched.widens.as_deref(), Some("ix_active_tenant"));
        assert!(matched.fix.sql.is_none());
        indexes[0].filter.predicate.as_mut().unwrap().applies = false;
        let unknown = choose_fix(&indexes, shape, 1, unavailable, create);
        assert!(unknown.widens.is_none());
        assert!(unknown.fix.summary.contains("ix_active_tenant"));
    }
}
