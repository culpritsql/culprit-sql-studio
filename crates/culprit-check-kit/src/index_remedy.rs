//! Decide whether a catalog already serves a key shape, can be widened, or needs a new index.
//! The caller supplies qualified filter observations and owns the SQL it may safely write.
use crate::index_findings::lower_set;
use culprit_model::catalog::IndexStat;
use culprit_model::{Fix, ResolvedServer, ServerInfo, format, t};

mod selection;
pub use selection::{CatalogIndex, choose_fix, serving_index};

pub enum ExistingIndexAdvice {
    /// Advice for the existing index, with a runnable statement when the engine permits one.
    Applicable(Fix),
    /// No statement can do it in place without changing what the index is; the sentence says why, so the caller can
    /// suggest a separate index instead.
    Refused(String),
}

impl ExistingIndexAdvice {
    pub fn into_fix(self) -> Fix {
        match self {
            Self::Applicable(fix) => fix,
            Self::Refused(summary) => Fix { summary, sql: None, cost: None },
        }
    }
}

/// The original definition and the subset of requested columns it still lacks.
pub struct ExistingIndexChange<'a> {
    server: ResolvedServer<'a>,
    pub index: &'a IndexStat,
    pub requested: &'a [String],
    missing: Vec<String>,
}

impl<'a> ExistingIndexChange<'a> {
    pub(crate) fn new(server: ResolvedServer<'a>, index: &'a IndexStat, requested: &'a [String]) -> Self {
        Self { server, index, requested, missing: index.missing_includes(requested) }
    }

    pub fn server(&self) -> &'a ServerInfo {
        self.server.wire()
    }

    pub fn admitted_server(&self) -> ResolvedServer<'a> {
        self.server
    }

    fn definition_refusal(&self) -> Option<String> {
        if self.missing.is_empty() {
            return Some(t!(
                "common.widen_index.held",
                index = &self.index.name,
                columns = format::list(self.requested)
            ));
        }
        if self.index.is_clustered {
            return Some(t!("common.widen_index.clustered", index = &self.index.name));
        }
        if self.index.is_primary_key {
            return Some(t!("common.widen_index.primary_key", index = &self.index.name));
        }
        None
    }

    pub(crate) fn unsupported(&self) -> ExistingIndexAdvice {
        self.separate_index(|| t!("common.widen_index.no_include", engine = self.server().engine.as_str()))
    }

    pub fn restore(&self, sql: Option<culprit_model::SuggestedSql>, mut summary: String) -> ExistingIndexAdvice {
        if !self.missing.is_empty() {
            summary.push(' ');
            summary.push_str(&t!(
                "common.bring_back.wanted",
                n = self.missing.len(),
                columns = format::list(&self.missing)
            ));
        }
        ExistingIndexAdvice::Applicable(Fix { summary, sql, cost: None })
    }

    pub fn separate_index(&self, reason: impl FnOnce() -> String) -> ExistingIndexAdvice {
        ExistingIndexAdvice::Refused(self.definition_refusal().unwrap_or_else(reason))
    }
}

/// More payload than this needs a review before recommending included columns.
pub const MAX_INCLUDE: usize = 6;

/// A plan can supply the same access shape as a measured request without inventing workload evidence.
#[derive(Clone, Copy)]
pub struct IndexShape<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub equality: &'a [String],
    pub inequality: &'a [String],
    pub include: &'a [String],
}

impl IndexShape<'_> {
    pub fn targets(self, schema: &str, table: &str) -> bool {
        self.schema.eq_ignore_ascii_case(schema) && self.table.eq_ignore_ascii_case(table)
    }

    pub fn keys(self) -> Vec<String> {
        self.equality.iter().chain(self.inequality).cloned().collect()
    }

    /// The equality keys may be permuted. Range keys must follow in the requested order.
    pub fn matches_prefix(self, keys: &[impl AsRef<str>]) -> bool {
        let Some((prefix, suffix)) = keys.split_at_checked(self.equality.len()) else { return false };
        suffix.len() >= self.inequality.len()
            && lower_set(prefix) == lower_set(self.equality)
            && self.inequality.iter().zip(suffix).all(|(a, b)| a.eq_ignore_ascii_case(b.as_ref()))
    }
}

/// A predicate can be present without evidence that every linked statement satisfies it.
pub struct FilterPredicate {
    pub applies: bool,
    pub description: String,
}

#[derive(Default)]
pub struct FilterEvidence {
    pub predicate: Option<FilterPredicate>,
    pub fixed_columns: Vec<String>,
}

impl FilterEvidence {
    /// Redaction retains predicate evidence independently of the displayed filter.
    /// The same statement identities must support both original and shared advice.
    pub fn from_queries(
        grammar: &culprit_model::GrammarProfile,
        table: &str,
        filter: Option<&str>,
        facts: Option<&culprit_model::catalog::IndexFilterFacts>,
        statements: &[(&str, &str)],
    ) -> Self {
        use crate::index_filter::{captured_equalities, fits_index_filter_parts, readable_filter};
        let fixed_columns =
            captured_equalities(facts, filter).unwrap_or_default().into_iter().map(|(column, _)| column).collect();
        let predicate = filter.map(|text| FilterPredicate {
            applies: fits_index_filter_parts(grammar, table, filter, facts, statements),
            description: readable_filter(text),
        });
        Self { predicate, fixed_columns }
    }

    pub fn applies(&self) -> bool {
        self.predicate.as_ref().is_none_or(|predicate| predicate.applies)
    }

    fn wording(&self) -> (&'static str, &str) {
        match &self.predicate {
            Some(predicate) => ("yes", &predicate.description),
            None => ("no", ""),
        }
    }
}

pub struct IndexFix {
    pub fix: Fix,
    pub widens: Option<String>,
    /// Catalog position used by the SQL writer. A name alone cannot identify its definition.
    pub rebuilt_row: Option<usize>,
}

impl IndexFix {
    fn widen(existing: &CatalogIndex<'_>, fix: Fix) -> Self {
        Self { rebuilt_row: fix.sql.as_ref().map(|_| existing.row), widens: Some(existing.name.to_owned()), fix }
    }
}

enum ExactMatch<I> {
    AlreadyServes(I),
    CanWiden(I),
    CannotWiden(I),
}

fn select_remedy<I>(
    exact: Option<ExactMatch<I>>,
    widen_overlap: impl FnOnce() -> Option<Remedy<I>>,
    create_note: impl FnOnce() -> Option<CreateNote<I>>,
) -> Remedy<I> {
    match exact {
        Some(ExactMatch::AlreadyServes(index)) => Remedy::Starts(index),
        Some(ExactMatch::CanWiden(index)) => Remedy::Widen(index),
        Some(ExactMatch::CannotWiden(index)) => Remedy::Create { refused: Some(index), note: create_note() },
        None => widen_overlap().unwrap_or_else(|| Remedy::Create { refused: None, note: create_note() }),
    }
}

fn word_remedy(
    shape: IndexShape<'_>,
    linked_count: usize,
    remedy: &Remedy<&CatalogIndex<'_>>,
    widen: impl Fn(usize, &[String]) -> Fix,
    create: impl Fn(&[String], &[String], String) -> Fix,
) -> IndexFix {
    match remedy {
        Remedy::Widen(existing) => IndexFix::widen(existing, widen(existing.row, shape.include)),
        Remedy::WidenOverlap { index, seeks, missing, add } => {
            let (filtered, filter) = index.filter.wording();
            let summary = if missing.is_empty() {
                t!(
                    "check.missing_index.fix.widen_covers",
                    index = index.name,
                    seeks = format::list(seeks),
                    filtered = filtered,
                    filter = filter,
                    add = format::list(add),
                    n = linked_count
                )
            } else {
                t!(
                    "check.missing_index.fix.widen_checks",
                    index = index.name,
                    seeks = format::list(seeks),
                    filtered = filtered,
                    filter = filter,
                    missing = format::list(missing),
                    add = format::list(add)
                )
            };
            IndexFix::widen(
                index,
                Fix {
                    summary: [summary, t!("check.missing_index.fix.keeps_definition")].join(" "),
                    ..widen(index.row, add)
                },
            )
        }
        Remedy::Create { refused, note } => {
            let keys = shape.keys();
            let mut summary: Vec<String> = refused.iter().map(|i| widen(i.row, shape.include).summary).collect();
            summary.push(t!(
                "check.missing_index.fix.create",
                keys = format::list(&keys),
                included = if shape.include.is_empty() { "no" } else { "yes" },
                include = format::list(shape.include)
            ));
            // Key order is a choice only among two or more columns compared with a value.
            if shape.equality.len() >= 2 {
                summary.push(t!("check.missing_index.fix.key_order"));
            }
            match note {
                Some(CreateNote::Bystander(i, has)) => summary.push(t!(
                    "check.missing_index.fix.bystander",
                    index = i.name,
                    has = if matches!(has, Has::Keys) { "keys" } else { "leads" },
                    seeks = match has {
                        Has::Keys => String::new(),
                        Has::Leads(seeks) => format::list(seeks),
                    },
                    filter = i.filter.wording().1,
                    asking = match linked_count {
                        0 => "none",
                        1 => "one",
                        _ => "many",
                    }
                )),
                Some(CreateNote::LacksRange { index, seeks, missing }) => {
                    let (filtered, filter) = index.filter.wording();
                    summary.push(t!(
                        "check.missing_index.fix.lacks_range",
                        index = index.name,
                        seeks = format::list(seeks),
                        filtered = filtered,
                        filter = filter,
                        missing = format::list(missing)
                    ));
                }
                None => {}
            }
            IndexFix { fix: create(&keys, shape.include, summary.join(" ")), widens: None, rebuilt_row: None }
        }
        Remedy::Starts(existing) => IndexFix {
            fix: Fix { summary: t!("check.missing_index.fix.starts", index = existing.name), sql: None, cost: None },
            widens: Some(existing.name.to_owned()),
            rebuilt_row: None,
        },
    }
}

/// What an index recommendation calls for (its include list already trimmed), decided before a word of it is written.
enum Remedy<I> {
    /// Widen the index that has its keys, or bring a disabled one back: `widen_index`'s statement.
    Widen(I),
    /// Widen an index that already finds the rows by all of the request's columns but those it then checks
    /// (`missing`), including `add`.
    WidenOverlap { index: I, seeks: Vec<String>, missing: Vec<String>, add: Vec<String> },
    /// Create a new index. `refused`: the index with its keys, which can't be widened (`widen_index` says why).
    Create { refused: Option<I>, note: Option<CreateNote<I>> },
    /// An index already starts with its columns.
    Starts(I),
}

/// What a new index's fix says of an index already on the table.
enum CreateNote<I> {
    /// A filtered index that has (or leads with) the request's columns, which its queries don't fit.
    Bystander(I, Has),
    /// An index that finds the rows by the request's equality columns but has no key for its range.
    LacksRange { index: I, seeks: Vec<String>, missing: Vec<String> },
}

/// What a filtered index has of a request it can't serve.
enum Has {
    /// The request's keys.
    Keys,
    /// Its leading keys are these of the request's columns.
    Leads(Vec<String>),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_permits_permuted_equality_keys_only_before_the_ordered_range() {
        let shape = IndexShape {
            schema: "billing",
            table: "invoice",
            equality: &["tenant".into(), "status".into()],
            inequality: &["due".into(), "id".into()],
            include: &["amount".into()],
        };
        assert!(shape.targets("BILLING", "Invoice"));
        assert!(!shape.targets("archive", "invoice"));
        assert!(shape.matches_prefix(&["STATUS", "tenant", "due", "id", "amount"]));
        assert!(!shape.matches_prefix(&["tenant"]));
        assert!(!shape.matches_prefix(&["status", "tenant", "id", "due"]));
        assert!(!shape.matches_prefix(&["status", "tenant", "due"]));
        assert!(!shape.matches_prefix(&["tenant", "tenant", "due", "id"]));
        assert!(!shape.matches_prefix(&["tenant", "due", "status", "id"]));
    }

    #[test]
    fn a_matching_index_blocks_unneeded_work_and_a_refused_widen_uses_only_the_create_path() {
        let on_overlap = || panic!("exact match must precede overlap");
        assert!(matches!(
            select_remedy(Some(ExactMatch::AlreadyServes("existing")), on_overlap, || panic!("unneeded create")),
            Remedy::Starts("existing"),
        ));
        assert!(matches!(
            select_remedy(Some(ExactMatch::CannotWiden("existing")), on_overlap, || Some(CreateNote::Bystander(
                "filtered",
                Has::Keys
            )),),
            Remedy::Create { refused: Some("existing"), note: Some(CreateNote::Bystander("filtered", Has::Keys)) },
        ));
    }
}
