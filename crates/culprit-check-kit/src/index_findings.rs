//! Decision and metric inputs shared by index diagnoses.

use crate::IndexTarget;

pub mod links;
pub mod partitions;
pub mod write_cost;

use crate::{
    Decision, Evidence, ImpactEvidence, MetricEvidence, MetricValue, ScoreBasis, Tense, Verdict, Words,
    evidence::RateBasis,
};
use culprit_model::catalog::{ConstraintIssue, ConstraintKind, ForeignKey, IndexStat, TableStat};
use culprit_model::dialect::{NewIndex, Online};
use culprit_model::finding::{Actionability, Category, Confidence, Subject, SubjectKind};
use culprit_model::{
    FindingFacts, MetricKey, Profile, ServerInfo, Severity, Unit, format::epoch_seconds, i18n::Message,
};
use culprit_model::{
    reports::advice::AdviceQuery,
    workload::{QueryStat, Workload},
};

pub fn advice_query<P, C, V, W>(workload: Option<&Workload<P, C, V, W>>, q: &QueryStat<P, C, V, W>) -> AdviceQuery {
    AdviceQuery {
        id: q.id.clone(),
        // Keep the entire private statement through analysis. A partial relation can make a database
        // look like a table to the disclosure scanner. Each public preview is bounded after projection.
        text: q.text.clone(),
        share: workload.map(|w| w.statement_share(q)),
        runs_per_day: workload.and_then(|w| match w.scans_of(q).filter(|_| !w.cadence(q).is_burst()) {
            Some(s) => Some(s.per_day(s.runs)),
            None => w.runs_per_day_of(q),
        }),
    }
}

pub struct IndexDecision {
    subject_key: String,
    subject: Subject,
    pub facts: FindingFacts,
    pub evidence: Evidence,
    pub severity: Severity,
    pub confidence: Confidence,
    pub actionability: Actionability,
    pub rate_basis: RateBasis,
    pub tense: Tense,
    pub metrics: Vec<IndexMetric>,
}

impl IndexDecision {
    pub fn new(key: impl Into<String>, subject: Subject) -> Self {
        Self {
            subject_key: key.into(),
            subject,
            facts: FindingFacts::default(),
            evidence: Evidence::default(),
            severity: Severity::Low,
            confidence: Confidence::Medium,
            actionability: Actionability::default(),
            rate_basis: RateBasis::Unknown,
            tense: Tense::Current,
            metrics: Vec::new(),
        }
    }

    pub fn set_query_impact(&mut self, share: f64, time_ms_per_day: Option<f64>) {
        self.evidence.impact =
            ImpactEvidence { score: ScoreBasis::DatabaseTimeShare(share), db_time_share: Some(share), time_ms_per_day };
    }

    pub fn finish<C>(mut self, value: C) -> Decision<IndexCase<C>> {
        let (metrics, labels) = self.metrics.into_iter().map(|metric| (metric.evidence, metric.label)).unzip();
        self.evidence.metrics = metrics;
        Decision {
            case: IndexCase {
                value,
                verdict: Verdict {
                    severity: self.severity,
                    confidence: self.confidence,
                    actionability: self.actionability,
                    category: Category::Indexes,
                },
                labels,
            },
            subject_key: self.subject_key,
            subject: self.subject,
            evidence: self.evidence,
            facts: self.facts,
            rate_basis: self.rate_basis,
            tense: self.tense,
        }
    }
}

pub struct IndexCase<C> {
    pub value: C,
    pub verdict: Verdict,
    labels: Vec<Message>,
}

impl<C> IndexCase<C> {
    pub fn words(&self, word: impl FnOnce(&C) -> Words) -> Words {
        let mut words = word(&self.value);
        words.metric_labels = self.labels.iter().map(Message::render).collect();
        words
    }
}

pub struct IndexMetric {
    evidence: MetricEvidence,
    label: Message,
}

impl IndexMetric {
    pub fn said(key: culprit_model::i18n::CatalogKey<'static>, value: f64, unit: Unit) -> Self {
        Self::keyed(key, MetricValue::Number { value, unit })
    }

    pub fn said_text(key: culprit_model::i18n::CatalogKey<'static>, value: String) -> Self {
        Self::keyed(key, MetricValue::Text(value))
    }

    /// A metric whose text is the name of an object.
    pub fn said_name(key: culprit_model::i18n::CatalogKey<'static>, name: String) -> Self {
        Self::keyed(key, MetricValue::Name(name))
    }

    fn keyed(key: culprit_model::i18n::CatalogKey<'static>, value: MetricValue) -> Self {
        Self {
            evidence: MetricEvidence {
                key: Some(MetricKey::parse(culprit_model::i18n::catalog_key_text(key)).expect("literal metric key")),
                value,
            },
            label: Message::catalog(key, &[]),
        }
    }

    /// None if nobody knows the size.
    pub fn size(bytes: Option<f64>) -> Option<Self> {
        bytes.map(|bytes| Self::said(culprit_model::key!("common.metric.size"), bytes, Unit::Bytes))
    }

    pub fn unkeyed(label: Message, value: f64, unit: Unit) -> Self {
        Self { evidence: MetricEvidence { key: None, value: MetricValue::Number { value, unit } }, label }
    }
}

/// Whether an index may be called unnecessary at all, whatever the reason is. Every rule that lets one go asks this
/// first. A key, constraint or storage index is needed for more than reads, a partition's copy is judged at its parent,
/// and somebody may still finish an unfinished one.
pub fn may_go(index: &IndexStat) -> bool {
    !(index.is_primary_key
        || index.is_exclusion
        || index.is_clustered
        || index.partition_of.is_some()
        || index.is_unfinished())
}

/// Whether only its reads justify the index. A unique one checks values as well, and one the optimizer can't use has
/// no reads.
pub fn justified_by_reads(index: &IndexStat) -> bool {
    may_go(index) && !index.is_unique && !index.is_disabled
}

/// Whether an index that only reads justify had none since its counters started. A small one costs too little to matter.
/// `None` for one without a size, because nobody can say whether it matters, unless every index does (`Profile::every_index_matters`).
pub fn unread_so_far(index: &IndexStat, every_index_matters: bool) -> Option<bool> {
    if !justified_by_reads(index) || index.reads != Some(0.0) {
        return Some(false);
    }
    if every_index_matters {
        return Some(true);
    }
    index.size_bytes.map(|size| size >= 64.0 * 1024.0)
}

/// The most days the index can have been there, as far as the scans can tell.
pub fn age_days(index: &IndexStat, taken_at: &str) -> Option<f64> {
    let created = epoch_seconds(index.created_at_latest.as_deref()?)?;
    Some(((epoch_seconds(taken_at)? - created) / 86_400.0).max(0.0))
}

/// Nothing counted an index's reads before it existed.
pub fn too_new(index: &IndexStat, taken_at: &str) -> bool {
    age_days(index, taken_at).is_some_and(|age| !crate::evidence::absence_is_supported(Some(age)))
}

pub fn subject(kind: SubjectKind, name: impl Into<String>) -> Subject {
    Subject { kind, name: name.into() }
}

/// Ranking score for findings measured in database time: sqrt(share) keeps a 4% query above a 1% one without letting
/// one giant query flatten everything else.
pub fn score_for_share(share: f64) -> f64 {
    crate::share_score(share).min(100.0)
}

/// Keep the original position or row when one definition owns the complete
/// index identity. A name alone cannot authorize an ambiguous index change.
pub fn unique_index<'a, T>(
    indexes: impl Iterator<Item = (T, &'a IndexStat)>,
    schema: &str,
    table: &str,
    name: &str,
) -> Option<(T, &'a IndexStat)> {
    let mut candidates = indexes.filter(|(_, index)| {
        index.schema.eq_ignore_ascii_case(schema)
            && index.table.eq_ignore_ascii_case(table)
            && index.name.eq_ignore_ascii_case(name)
    });
    let candidate = candidates.next()?;
    candidates.next().is_none().then_some(candidate)
}

pub fn plan_target_in(
    database: &str,
    policy: &culprit_model::PlanProfile,
    node: &culprit_model::plan::PlanNode,
) -> Option<(String, String)> {
    let (schema, table) = relation_target_in(database, node.advice_relation(policy)?)?;
    Some((schema.to_owned(), table.to_owned()))
}

/// A plan may omit the database, but an explicit catalog owns its relation.
/// Preserve decoded parts so dots inside identifiers never become qualifiers.
pub fn relation_target_in<'a>(database: &str, name: &'a culprit_model::PlanRelationName) -> Option<(&'a str, &'a str)> {
    if name.catalog.as_ref().is_some_and(|catalog| catalog.as_str() != database) {
        return None;
    }
    Some((name.schema.as_ref()?.as_str(), name.relation.as_str()))
}

/// Compare borrowed key names without allocating sorted copies of both sets.
pub fn same_key_set<'a>(left: impl Iterator<Item = &'a str> + Clone, right: &[String]) -> bool {
    left.clone().all(|l| right.iter().any(|r| r.eq_ignore_ascii_case(l)))
        && right.iter().all(|r| left.clone().any(|l| l.eq_ignore_ascii_case(r)))
}

pub fn lower_set(items: &[impl AsRef<str>]) -> Vec<String> {
    let mut v: Vec<String> = items.iter().map(|s| s.as_ref().to_ascii_lowercase()).collect();
    v.sort();
    v.dedup();
    v
}

pub fn index_name(table: &str, columns: &[String]) -> String {
    const MAX_GENERATED_NAME_CHARS: usize = 60;
    let mut name = format!("IX_{table}");
    for c in columns {
        name.push('_');
        name.push_str(&c.replace(' ', ""));
    }
    name.chars().filter(|c| c.is_alphanumeric() || *c == '_').take(MAX_GENERATED_NAME_CHARS).collect()
}

#[allow(clippy::too_many_arguments)]
pub fn create_statement_index_sql_in(
    server: &ServerInfo,
    table_schema: &str,
    table_name: &str,
    table_kind: Option<&str>,
    token: &str,
    columns: &[String],
    keys: &[&str],
    profile: &Profile,
) -> Option<String> {
    // A validated statement rewrite preserves the user's original table token and key spelling.
    let dialect = profile.table_dialect(table_kind);
    let name = generated_name(profile, table_name, columns);
    let online = online_mode(server, profile);
    dialect.create_index_with_keys(&NewIndex { target: token, table_schema, name: &name, keys, online })
}

/// The name of a new index, spelled as its engine writes names.
pub fn generated_name(profile: &Profile, table: &str, keys: &[String]) -> String {
    let name = index_name(table, keys);
    if profile.preserves_generated_index_name_case() { name } else { name.to_ascii_lowercase() }
}

/// Linting and generated SQL must use the same edition decision.
pub fn supports_online_index_in(server: &ServerInfo, profile: &Profile) -> bool {
    &server.engine == profile.id
        && profile.server_policy(server).is_ok_and(|policy| profile.supports_online_rebuild(policy))
}

fn online_mode(server: &ServerInfo, profile: &Profile) -> Online {
    if supports_online_index_in(server, profile) { Online::Yes } else { Online::No }
}

impl<'a> IndexTarget<'a> {
    /// `row` is what a scan has of the table, and `tables` are all that it has.
    pub fn new(
        schema: &'a str,
        table: &'a str,
        row: Option<&'a TableStat>,
        tables: impl Iterator<Item = &'a TableStat>,
    ) -> Self {
        let partitions = row.map(|row| partitions::partitions_of(tables, &row.schema, &row.name));
        Self {
            schema,
            table,
            kind: row.and_then(|row| row.kind.as_deref()),
            partitions: partitions.unwrap_or_default(),
        }
    }

    /// Generate a prospective index from the admitted server's own dialect and edition.
    pub fn create(
        &self,
        server: culprit_model::ResolvedServer<'_>,
        keys: &[String],
        include: &[String],
        filter: Option<&str>,
    ) -> Option<culprit_model::AdviceSql> {
        let name = generated_name(server.engine().spec(), self.table, keys);
        self.definition(server, &name, false, keys, include, filter)
    }

    fn definition(
        &self,
        server: culprit_model::ResolvedServer<'_>,
        name: &str,
        unique: bool,
        keys: &[String],
        include: &[String],
        filter: Option<&str>,
    ) -> Option<culprit_model::AdviceSql> {
        let profile = server.engine().spec();
        profile.table_dialect(self.kind).create_index_advice(&culprit_model::NewIndexSpec {
            target: culprit_model::AdviceRelation::Qualified { schema: self.schema, table: self.table },
            unique,
            name,
            keys: culprit_model::AdviceIndexKeys::Catalog(keys),
            include,
            filter,
            online: online_mode(server.wire(), profile),
            parts: &partitions::parts(&self.partitions, name, keys, profile),
        })
    }
}

/// Recreate the observed definition for drift only after native layout admission.
/// An engine that requires distribution metadata must keep its recorded SQL.
pub fn recreate_index(
    server: culprit_model::ResolvedServer<'_>,
    target: IndexTarget<'_>,
    index: &culprit_model::catalog::IndexStat,
) -> Option<culprit_model::SuggestedSql> {
    if index.is_primary_key || index.is_clustered || index.columns.is_empty() {
        return None;
    }
    if server.engine().spec().requires_native_index_definition() {
        return index
            .definition
            .as_ref()
            .map(|sql| culprit_model::SuggestedSql::engine_statement(format!("{};", sql.trim_end_matches(';'))));
    }
    target
        .definition(server, &index.name, index.is_unique, &index.columns, &index.include, index.filter.as_deref())
        .map(Into::into)
}

/// The statement that takes an index out of use, with what it does to everybody else on the table.
#[derive(Clone, Default)]
pub struct IndexRemoval {
    pub sql: Option<culprit_model::AdviceSql>,
    warning: Option<culprit_model::i18n::CatalogKey<'static>>,
}

impl IndexRemoval {
    /// The index stays, but no query reads it any more. Nobody has to wait for that.
    pub fn hide(sql: culprit_model::AdviceSql) -> Self {
        Self { sql: Some(sql), warning: None }
    }

    pub fn drop_in(table_kind: Option<&str>, schema: &str, table: &str, index: &str, profile: &Profile) -> Self {
        let dialect = profile.table_dialect(table_kind);
        Self { sql: dialect.drop_index_advice(schema, table, index), warning: dialect.drop_index_warning() }
    }

    /// The advice that comes with the statement. If others can't go on meanwhile, it begins with that.
    pub fn advise(&self, advice: String) -> String {
        let warning = self.warning.map(|key| Message::catalog(key, &[]).render());
        warning.into_iter().chain([advice]).collect::<Vec<_>>().join(" ")
    }
}

/// Inserts establish the row counter. Some sources report only that value.
pub fn table_row_writes(table: &TableStat) -> Option<f64> {
    Some(table.inserts? + table.updates.unwrap_or(0.0) + table.deletes.unwrap_or(0.0))
}

/// Inserts, updates and deletes on a table since its counters started, and the days they cover (at least an hour).
/// Prefer the first primary or clustered counter over the table's row totals.
pub fn measured_table_writes<'a>(
    table: &TableStat,
    indexes: impl Iterator<Item = &'a IndexStat>,
    taken_at: &str,
) -> Option<(f64, f64)> {
    let days = crate::settings::table_counter_days(table, taken_at)?;
    Some((table_write_total(Some(table), indexes)?, days))
}

pub fn table_write_total<'a>(
    table: Option<&TableStat>,
    mut indexes: impl Iterator<Item = &'a IndexStat>,
) -> Option<f64> {
    indexes
        .find(|index| index.is_clustered || index.is_primary_key)
        .and_then(|index| index.writes)
        .or_else(|| table.and_then(table_row_writes))
}

/// Preserve catalog order. A key that still checks new writes is enforced even
/// when existing rows have never been validated.
pub fn enforced_foreign_keys<'a>(
    keys: &'a [ForeignKey],
    constraints: &'a [ConstraintIssue],
) -> impl Iterator<Item = &'a ForeignKey> {
    keys.iter().filter(move |key| {
        !key.columns.is_empty()
            && !constraints.iter().any(|issue| {
                issue.kind == ConstraintKind::ForeignKey
                    && issue.disabled
                    && issue.name.eq_ignore_ascii_case(&key.name)
                    && issue.schema.eq_ignore_ascii_case(&key.schema)
                    && issue.table.eq_ignore_ascii_case(&key.table)
            })
    })
}

/// Whether a statement on the child table goes through the foreign key: it names a key column, deletes from or
/// updates the parent (the database checks the key then), or joins the two tables (a column of one compared with a
/// column of the other). Naming the parent alone isn't enough: `SELECT (SELECT count(*) FROM orders), (SELECT count(*)
/// FROM order_items)` uses no key. Utility statements (DDL, EXPLAIN, maintenance) never count, even when they mention
/// them.
pub fn uses_foreign_key_in(grammar: &culprit_model::dialect::GrammarProfile, text: &str, fk: &ForeignKey) -> bool {
    // A name in a comment or in a literal uses nothing.
    let code = culprit_model::sql::code_for_grammar(text, grammar);
    let lower = code.text.to_lowercase();
    let first = lower.trim_start().split(|c: char| !c.is_alphanumeric()).next().unwrap_or("");
    if matches!(first, "create" | "alter" | "drop" | "explain" | "vacuum" | "analyze" | "copy" | "truncate" | "reindex")
    {
        return false;
    }
    // A read that only returns the key column doesn't search by it: look from FROM on (joins, filters, subqueries).
    let searched = match first {
        "select" | "with" => code.after_from().map(str::to_lowercase),
        _ => None,
    };
    let searched = searched.as_deref().unwrap_or(&lower);
    if fk.columns.iter().any(|c| has_word(searched, &c.to_lowercase())) {
        return true;
    }
    let leaf = |name: &str| name.rsplit('.').next().unwrap_or(name).to_string();
    let (parent, child) = (fk.ref_table.to_lowercase(), fk.table.to_lowercase());
    let tables = culprit_model::sql::tables_in_for_grammar(text, grammar);
    // A delete or an update whose target is the parent.
    let main = culprit_model::sql::main_statement(text, grammar).trim_start().to_lowercase();
    if (main.starts_with("delete") || main.starts_with("update") || main.starts_with("merge"))
        && tables.first().is_some_and(|t| leaf(t) == parent)
    {
        return true;
    }
    // A column of the parent compared with a column of the child (`i.order_id = o.id`), each qualified by its table or
    // an alias the statement gives it.
    let aliases = culprit_model::sql::table_aliases_for_grammar(text, grammar);
    let table_of = |column: &str| -> Option<String> {
        let (qualifier, _) = column.rsplit_once('.')?;
        let qualifier = leaf(qualifier);
        Some(aliases.iter().find(|(alias, _)| *alias == qualifier).map_or(qualifier, |(_, name)| leaf(name)))
    };
    let plain: String = lower.chars().filter(|c| !matches!(c, '"' | '`' | '[' | ']')).collect();
    let name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '$');
    plain.match_indices('=').any(|(at, _)| {
        let before = plain[..at].trim_end();
        if before.ends_with(['<', '>', '!']) {
            return false;
        }
        let after = plain[at + 1..].trim_start();
        // Past the whole character that ends the name: a byte past its start can land inside a multi-byte one.
        let left = &before[before.char_indices().rev().find(|(_, c)| !name(*c)).map_or(0, |(p, c)| p + c.len_utf8())..];
        let right = &after[..after.find(|c: char| !name(c)).unwrap_or(after.len())];
        match (table_of(left), table_of(right)) {
            (Some(a), Some(b)) => (a == parent && b == child) || (a == child && b == parent),
            _ => false,
        }
    })
}

/// `word` appears in `text` as a whole identifier, not inside a longer one (`order_id` is not in `suborder_id`).
fn has_word(text: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(ident) && !after.is_some_and(ident)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_index_with_another_job_isnt_justified_by_its_reads() {
        let justified = |change: fn(&mut IndexStat)| {
            let mut index = crate::index_remedy::test_index("ix_invoice", &["day"], None);
            change(&mut index);
            justified_by_reads(&index)
        };
        assert!(justified(|_| {}));
        let jobs: [fn(&mut IndexStat); 7] = [
            |index| index.is_primary_key = true,
            |index| index.is_unique = true,
            |index| index.is_exclusion = true,
            |index| index.is_clustered = true,
            |index| index.is_disabled = true,
            |index| index.partition_of = Some("dbo.invoice".into()),
            |index| index.state = Some(culprit_model::IndexState::Building),
        ];
        assert_eq!(jobs.map(justified), [false; 7]);
    }

    /// Whoever drops an index that a colleague is building throws hours of work away.
    #[test]
    fn an_index_that_somebody_may_still_finish_never_goes() {
        use culprit_model::IndexState::{self, Active, Building, Disabled, Incomplete, Invalid, MaybeBuilding};
        let goes = |state: IndexState| {
            let mut index = crate::index_remedy::test_index("ix_invoice", &["day"], None);
            index.state = Some(state);
            may_go(&index)
        };
        assert_eq!([Building, MaybeBuilding, Incomplete].map(goes), [false; 3]);
        assert_eq!([Active, Disabled, Invalid].map(goes), [true; 3], "nobody is at work on it");
    }

    #[test]
    fn enforced_keys_preserve_order_and_distinguish_disabled_from_unvalidated() {
        let key = |schema: &str, table: &str| ForeignKey {
            schema: schema.into(),
            table: table.into(),
            name: "order_fk".into(),
            columns: vec!["order_id".into()],
            ref_schema: schema.into(),
            ref_table: "orders".into(),
            ref_columns: vec!["id".into()],
            delete_rule: None,
        };
        let mut keys = [
            key("sales", "items"),
            key("legacy", "items"),
            key("sales", "invoices"),
            key("sales", "discounts"),
            key("sales", "drafts"),
        ];
        keys[4].columns.clear();
        let issue = |table: &str, kind, disabled| ConstraintIssue {
            schema: "SALES".into(),
            table: table.into(),
            name: "ORDER_FK".into(),
            kind,
            disabled,
            inheritance_child: false,
        };
        let constraints = [
            issue("ITEMS", ConstraintKind::ForeignKey, true),
            issue("invoices", ConstraintKind::ForeignKey, false),
            issue("discounts", ConstraintKind::Check, true),
        ];
        let held: Vec<_> =
            enforced_foreign_keys(&keys, &constraints).map(|key| (key.schema.as_str(), key.table.as_str())).collect();
        assert_eq!(held, [("legacy", "items"), ("sales", "invoices"), ("sales", "discounts")]);
    }
}
