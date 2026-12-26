//! Decide whether a catalog already serves a key shape, can be widened, or needs a new index.
//! The caller supplies qualified filter observations and owns the SQL it may safely write.
use crate::index_findings::lower_set;
use culprit_model::catalog::{ForeignKey, IndexStat};
use culprit_model::{Fix, ResolvedServer, ServerInfo, format, t};

mod selection;
pub use selection::{CatalogIndex, choose_fix, serving_index};

/// A native recommendation uses the same admitted catalog, counter window and
/// SQL policy as portable index diagnoses. Positions are original catalog offsets.
pub trait IndexCatalog<'a>: Send + Sync {
    fn base(&self) -> &'a culprit_model::SnapshotBase;
    fn reading(&self) -> crate::counter_period::CounterWindow;
    /// Whether the counted reads are those of every server that serves any.
    fn all_read_members(&self) -> bool;
    /// Absent when the position is foreign. Disuse and a proven covering index
    /// already have a portable diagnosis for the same catalog row.
    fn covered_drop(&self, position: usize) -> Option<bool>;

    fn scan_rows(&self, node: &culprit_model::plan::PlanNode, schema: &str, table: &str) -> Option<f64>;
    fn leading_index(&self, schema: &str, table: &str, equality: &[String], keys: &[String]) -> Option<&'a IndexStat>;
    fn serving(&self, shape: IndexShape<'_>) -> Option<(&'a IndexStat, Vec<String>)>;
    /// Whether an index finds the rows that refer to one key, so that a change of the key reads no whole table.
    fn serves_foreign_key(&self, key: &ForeignKey) -> bool;

    fn remedy(
        &self,
        shape: IndexShape<'_>,
        linked: &[&culprit_model::workload::QueryStat],
        policies: &crate::engine_policy::AnalysisPolicies,
    ) -> IndexFix;
    /// The same choice for a table that the scan has, with its [`Self::write_cost`].
    fn remedy_costing(
        &self,
        shape: IndexShape<'_>,
        linked: &[&culprit_model::workload::QueryStat],
        policies: &crate::engine_policy::AnalysisPolicies,
        writes: Option<crate::index_findings::write_cost::IndexWriteCost>,
    ) -> IndexFix;
    /// What one more index costs the writes of a table. Every finding and every advice takes it from here, so that
    /// they count the same writes over the same period.
    fn write_cost(&self, schema: &str, table: &str) -> Option<crate::index_findings::write_cost::IndexWriteCost>;
}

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
    fn unchanged(existing: &CatalogIndex<'_>, summary: String) -> Self {
        Self::widen(existing, Fix { summary, sql: None, cost: None })
    }

    fn widen(existing: &CatalogIndex<'_>, fix: Fix) -> Self {
        Self {
            rebuilt_row: fix.sql.as_ref().map(|_| existing.row),
            widens: Some(existing.definition.name.clone()),
            fix,
        }
    }
}

fn word_remedy(
    shape: IndexShape<'_>,
    linked_count: usize,
    remedy: Remedy<&CatalogIndex<'_>>,
    create: impl FnOnce(&[String], &[String], String) -> Fix,
) -> IndexFix {
    match remedy {
        Remedy::Widen(existing, fix) => IndexFix::widen(existing, fix),
        Remedy::WidenOverlap { index, seeks, missing, add, fix } => {
            let (filtered, filter) = index.filter.wording();
            let summary = if missing.is_empty() {
                t!(
                    "check.missing_index.fix.widen_covers",
                    index = &index.definition.name,
                    seeks = format::list(&seeks),
                    filtered = filtered,
                    filter = filter,
                    add = format::list(&add),
                    n = linked_count
                )
            } else {
                t!(
                    "check.missing_index.fix.widen_checks",
                    index = &index.definition.name,
                    seeks = format::list(&seeks),
                    filtered = filtered,
                    filter = filter,
                    missing = format::list(&missing),
                    add = format::list(&add)
                )
            };
            IndexFix::widen(
                index,
                Fix { summary: [summary, t!("check.missing_index.fix.keeps_definition")].join(" "), ..fix },
            )
        }
        Remedy::Create { refused, note } => {
            let keys = shape.keys();
            let mut summary: Vec<String> = refused.into_iter().collect();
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
                    index = &i.definition.name,
                    has = if matches!(has, Has::Keys) { "keys" } else { "leads" },
                    seeks = match has {
                        Has::Keys => String::new(),
                        Has::Leads(seeks) => format::list(&seeks),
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
                        index = &index.definition.name,
                        seeks = format::list(&seeks),
                        filtered = filtered,
                        filter = filter,
                        missing = format::list(&missing)
                    ));
                }
                None => {}
            }
            IndexFix { fix: create(&keys, shape.include, summary.join(" ")), widens: None, rebuilt_row: None }
        }
        Remedy::Starts(existing) => {
            IndexFix::unchanged(existing, t!("check.missing_index.fix.starts", index = &existing.definition.name))
        }
        Remedy::Building(existing) => {
            IndexFix::unchanged(existing, t!("check.missing_index.fix.building", index = &existing.definition.name))
        }
    }
}

/// Keep the engine's exact change with the selected definition and its supporting evidence.
enum Remedy<I> {
    /// Widen the index that has its keys, or bring a disabled one back: `widen_index`'s statement.
    Widen(I, Fix),
    /// Widen an index that already finds the rows by all of the request's columns but those it then checks
    /// (`missing`), including `add`.
    WidenOverlap { index: I, seeks: Vec<String>, missing: Vec<String>, add: Vec<String>, fix: Fix },
    /// The new index explanation retains the refusal on an exact match, when present.
    Create { refused: Option<String>, note: Option<CreateNote<I>> },
    /// An index already starts with its columns.
    Starts(I),
    /// Somebody is building one that will.
    Building(I),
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
pub(crate) fn test_index(name: &str, columns: &[&str], filter: Option<&str>) -> IndexStat {
    serde_json::from_value(serde_json::json!({
        "schema": "dbo", "table": "invoice", "name": name, "kind": "ordered",
        "columns": columns, "include": [], "filter": filter, "is_unique": false,
        "is_primary_key": false, "is_clustered": false, "is_disabled": false
    }))
    .unwrap()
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
    fn only_the_engine_says_why_the_index_of_a_primary_key_stays_as_it_is() {
        let scan = crate::test_support::ScanFixture::healthy().admit();
        let server = ResolvedServer::open(&scan.base().fields().server, scan.engine()).unwrap();
        let answer = |change: fn(&mut IndexStat), requested: &str| {
            let mut index = test_index("pk_invoice", &["id"], None);
            index.is_primary_key = true;
            change(&mut index);
            let requested = [requested.to_owned()];
            let change = ExistingIndexChange::new(server, &index, &requested);
            change.separate_index(|| "the engine's own reason".into()).into_fix().summary
        };
        assert_eq!(answer(|_| (), "amount"), "the engine's own reason");
        // On every engine, there is nothing to add to an index that holds the column already.
        assert_eq!(answer(|_| (), "id"), t!("common.widen_index.held", index = "pk_invoice", columns = "id"));
        let clustered = answer(|index| index.is_clustered = true, "amount");
        assert_eq!(clustered, t!("common.widen_index.clustered", index = "pk_invoice"));
    }

    #[test]
    fn a_matching_index_blocks_unneeded_work_and_a_refused_widen_uses_only_the_create_path() {
        let grammar = crate::test_support::profile::engine().grammar();
        let columns = ["tenant", "owner", "status"];
        let existing = test_index("existing", &columns, None);
        let filtered = test_index("filtered", &columns, Some("archived = 0"));
        let overlap = test_index("overlap", &columns[..2], None);
        let indexes = [
            CatalogIndex::from_observation(7, &overlap, true, grammar, &[]),
            CatalogIndex::from_observation(8, &filtered, true, grammar, &[]),
            CatalogIndex::from_observation(9, &existing, true, grammar, &[]),
        ];
        let shape = IndexShape {
            schema: "dbo",
            table: "invoice",
            equality: &columns.map(str::to_owned),
            inequality: &[],
            include: &[],
        };
        let served =
            choose_fix(&indexes, shape, 1, |_, _| panic!("already covered"), |_, _, _| panic!("unneeded create"));
        assert_eq!(served.widens.as_deref(), Some("existing"));
        assert!(served.fix.sql.is_none());

        let shape = IndexShape { include: &["amount".into()], ..shape };
        let refusal = String::from("cannot rebuild this definition");
        let refused = choose_fix(
            &indexes,
            shape,
            1,
            |index, include| {
                assert!(std::ptr::eq(index, &existing));
                assert_eq!(include, &["amount"]);
                ExistingIndexAdvice::Refused(refusal)
            },
            |_, _, summary| Fix { summary, sql: None, cost: None },
        );
        assert!(refused.widens.is_none());
        assert!(refused.fix.summary.starts_with("cannot rebuild this definition"));
        assert!(refused.fix.summary.contains("filtered"));
    }

    #[test]
    fn exact_and_overlapping_index_changes_consume_one_assessment_and_retain_its_cost() {
        let grammar = crate::test_support::profile::engine().grammar();
        let index = test_index("ix_invoice", &["tenant", "owner"], None);
        let indexes = [CatalogIndex::from_observation(8, &index, true, grammar, &[])];
        for (columns, requested) in
            [(vec!["tenant", "owner"], vec!["amount"]), (vec!["tenant", "owner", "status"], vec!["status", "amount"])]
        {
            let shape = IndexShape {
                schema: "dbo",
                table: "invoice",
                equality: &columns.into_iter().map(str::to_owned).collect::<Vec<_>>(),
                inequality: &[],
                include: &["amount".into()],
            };
            let assessed = ExistingIndexAdvice::Applicable(Fix {
                summary: "an admitted change".into(),
                sql: None,
                cost: Some("one rebuild".into()),
            });
            let selected = choose_fix(
                &indexes,
                shape,
                1,
                |definition, include| {
                    assert!(std::ptr::eq(definition, &index));
                    assert_eq!(include, requested.as_slice());
                    assessed
                },
                |_, _, _| panic!("an approved index change must be retained"),
            );
            assert_eq!(selected.widens.as_deref(), Some("ix_invoice"));
            assert_eq!(selected.fix.cost.as_deref(), Some("one rebuild"));
            assert!(selected.rebuilt_row.is_none());
        }
    }
}
