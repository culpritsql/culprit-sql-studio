//! Portable index diagnoses with the native scope and access layout supplied by the admitted host.
use culprit_check_kit::index_findings::{IndexCase, IndexDecision, IndexMetric};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Scan, ScoreBasis, Verdict, Wording, Words,
    severity_score,
};
use culprit_model::catalog::{ForeignKey, IndexStat};
use culprit_model::coverage::source_outcome;
use culprit_model::finding::{CatalogObjectRef, Category, Confidence, FixActionKind, Subject, SubjectKind};
use culprit_model::i18n::Message;
use culprit_model::{
    Capability, EngineOwners, EngineRefusal, Fix, Result, Severity, SnapshotBase, SourceState, Unit, format, key,
    message, t,
};
use std::sync::Arc;

pub mod catalog;
mod duplicate;
pub mod filter_groups;
pub mod filtered_scan;
pub mod foreign_keys;
pub(crate) mod insert;
pub mod notes;
pub mod overindexed;
mod overlap;
pub mod scan_heavy;
pub mod unused;
pub mod wording;

use catalog::{CatalogReview, KeyLayout, SearchIndex, Usage};
use duplicate::DuplicateIndex;
use overlap::OverlappingIndex;

use culprit_check_kit::counter_period::CounterPeriod;

/// A plan can omit the schema. Any table with this name keeps the target plausible.
/// Missing catalog data and current activity both preclude a disappearance verdict.
pub fn table_gone<'a>(table: &str, names: impl Iterator<Item = &'a str>, all_history: impl FnOnce() -> bool) -> bool {
    let mut names = names.peekable();
    names.peek().is_some() && !names.any(|name| name.eq_ignore_ascii_case(table)) && all_history()
}

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CounterReading {
    pub period: CounterPeriod,
    pub days: Option<f64>,
    pub say_per_day: bool,
    pub(crate) may_have_reset: bool,
}

impl CounterReading {
    pub fn observed<P, C, V, W>(
        server: &culprit_model::ServerInfo,
        workload: Option<&culprit_model::workload::Workload<P, C, V, W>>,
        uptime_hours: Option<f64>,
        taken_at: &str,
        profile: &culprit_model::Profile,
    ) -> Self {
        use culprit_check_kit::settings;
        let days = settings::counter_days_for_rate(uptime_hours);
        Self {
            period: settings::CounterClock::observed(server, workload, uptime_hours, taken_at, profile).period(),
            days,
            say_per_day: days.is_some_and(|days| settings::counters_measure_a_day(server, workload, days, profile)),
            may_have_reset: settings::statement_counters_may_have_reset(server, workload, profile),
        }
    }
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CatalogFacts<'a> {
    pub catalog_available: bool,
    pub layouts: Vec<KeyLayout<'a>>,
    pub usage: Usage,
}

#[derive(Clone, Copy)]
pub enum CatalogRule {
    Duplicate,
    Overlapping,
    OverIndexed,
    Unused,
}

impl CatalogRule {
    pub fn declaration(self, id: culprit_model::CheckId) -> CheckDecl {
        match self {
            Self::Duplicate => duplicate::declaration(id),
            Self::Overlapping => overlap::declaration(id),
            Self::OverIndexed => overindexed::declaration(id),
            Self::Unused => unused::declaration(id),
        }
    }
}

/// One catalog observation belongs to one admitted base and one engine profile.
/// Cloned check bindings borrow the same rows and share the comparison result.
#[derive(Clone)]
pub struct AdmittedCatalog<'a> {
    base: &'a SnapshotBase,
    review: Arc<CatalogReview<'a>>,
    server: culprit_model::ResolvedServer<'a>,
    reading: CounterReading,
    complete: bool,
    available: bool,
}

impl filter_groups::ScanCatalog for AdmittedCatalog<'_> {
    fn database(&self) -> &str {
        &self.base.fields().server.database
    }

    fn table_rows(&self, schema: &str, table: &str) -> Option<f64> {
        self.base.table(schema, table)?.rows
    }

    fn indexes(&self) -> impl Iterator<Item = SearchIndex<'_>> {
        self.search_indexes()
    }
}

impl<'a> AdmittedCatalog<'a> {
    pub fn admit(scan: &Scan<'a>, contribution: &Contributed<CatalogFacts<'a>>) -> Result<Self> {
        let facts = scan.contribution(contribution)?;
        let base = scan.base();
        let fields = base.fields();
        if facts.layouts.len() != fields.indexes.len() {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let rows = fields
            .indexes
            .iter()
            .zip(&facts.layouts)
            .map(|(index, layout)| SearchIndex::from_catalog(index, *layout))
            .collect();
        let review =
            CatalogReview::new(rows, &fields.foreign_keys, facts.usage, fields.taken_at.as_str(), scan.engine().spec());
        let workload = fields.workload.as_ref();
        Ok(Self {
            base,
            review: Arc::new(review),
            server: culprit_model::ResolvedServer::open(&fields.server, scan.engine())?,
            reading: CounterReading::observed(
                &fields.server,
                workload,
                fields.pressure.as_ref().and_then(|p| p.uptime_hours),
                fields.taken_at.as_str(),
                scan.engine().spec(),
            ),
            complete: workload.is_some_and(|w| culprit_check_kit::evidence::complete_workload(w, &fields.sources)),
            available: facts.catalog_available,
        })
    }

    pub(crate) fn require_scan(&self, scan: &Scan<'_>) -> Result<&'static culprit_model::Profile> {
        let profile = scan.engine().spec();
        if std::ptr::eq(scan.base(), self.base) && std::ptr::eq(profile, self.review.profile) {
            Ok(profile)
        } else {
            Err(EngineRefusal::InvalidSource.into())
        }
    }

    pub fn base(&self) -> &'a SnapshotBase {
        self.base
    }

    pub(crate) fn search_indexes(&self) -> impl Clone + Iterator<Item = SearchIndex<'a>> + '_ {
        self.review.rows.iter().copied()
    }

    pub fn available(&self) -> bool {
        self.available
    }

    pub fn usage(&self) -> Usage {
        self.review.usage
    }

    pub fn reading(&self) -> CounterReading {
        self.reading
    }

    fn target<'t>(&self, schema: &'t str, table: &'t str) -> culprit_check_kit::IndexTarget<'t>
    where
        'a: 't,
    {
        culprit_check_kit::IndexTarget {
            schema,
            table,
            kind: self.base.table(schema, table).and_then(|row| row.kind.as_deref()),
        }
    }

    fn write_cost(&self, schema: &str, table: &str) -> Option<wording::IndexWriteCost> {
        let (writes, days) = culprit_check_kit::index_findings::measured_table_writes(
            self.base.table(schema, table),
            self.base.indexes_on(schema, table),
            self.base.fields().pressure.as_ref().and_then(|p| p.uptime_hours),
        )?;
        Some(wording::IndexWriteCost::observed(format!("{schema}.{table}"), self.reading, self.usage(), writes, days))
    }

    fn statement(&self, position: usize) -> Result<&'a culprit_model::workload::QueryStat> {
        self.base.queries().get(position).ok_or_else(|| EngineRefusal::InvalidSource.into())
    }

    fn history(&self, query: &culprit_model::workload::QueryStat) -> bool {
        culprit_check_kit::evidence::query_is_history(self.base.fields().workload.as_ref(), query, self.complete)
    }

    fn impact(
        &self,
        queries: &[&culprit_model::workload::QueryStat],
    ) -> Option<culprit_check_kit::workload_finding::QueryImpact> {
        culprit_check_kit::workload_finding::query_impact(self.base.fields().workload.as_ref()?, queries)
    }

    /// A native recommendation adds no evidence when these counters already establish
    /// disuse or a covering index makes this one redundant. A foreign position has no verdict.
    pub fn covered_drop(&self, position: usize) -> Option<bool> {
        let catalog = &self.review;
        let row = catalog.rows.get(position)?;
        Some(
            catalog.usage.proves_unused(row.index, catalog.taken_at)
                || catalog.covered().iter().any(|&(redundant, _)| redundant == position),
        )
    }

    /// Exclude work already covered by another diagnosis. A rebuild follows
    /// the plan's case-insensitive lookup. Catalog comparisons use exact names.
    pub fn covered_or_rebuilt(&self, rebuilt: impl Iterator<Item = usize>) -> Result<Vec<usize>> {
        use std::collections::HashSet;
        let catalog = &self.review;
        let normalized = |row: &SearchIndex<'_>| {
            (
                row.index.schema.to_ascii_lowercase(),
                row.index.table.to_ascii_lowercase(),
                row.index.name.to_ascii_lowercase(),
            )
        };
        let rebuilt = rebuilt
            .map(|position| catalog.rows.get(position).map(normalized).ok_or(EngineRefusal::InvalidSource))
            .collect::<std::result::Result<HashSet<_>, _>>()?;
        let covered: HashSet<_> = catalog.covered().iter().map(|(a, _)| catalog.rows[*a].identity()).collect();
        Ok(catalog
            .rows
            .iter()
            .enumerate()
            .filter_map(|(position, row)| {
                (covered.contains(&row.identity()) || (!rebuilt.is_empty() && rebuilt.contains(&normalized(row))))
                    .then_some(position)
            })
            .collect())
    }
}

pub struct CatalogCheck<'a> {
    catalog: AdmittedCatalog<'a>,
    rule: CatalogRule,
    declaration: CheckDecl,
}

impl<'a> CatalogCheck<'a> {
    pub fn bind(catalog: AdmittedCatalog<'a>, rule: CatalogRule, id: culprit_model::CheckId) -> Self {
        Self { catalog, rule, declaration: rule.declaration(id) }
    }
}

pub enum CatalogCase<'a> {
    Duplicate(IndexCase<DuplicateIndex<'a>>),
    Overlapping(IndexCase<OverlappingIndex<'a>>),
    OverIndexed(IndexCase<overindexed::OverIndexed<'a>>),
    Unused(IndexCase<unused::UnreadIndexes<'a>>),
}

impl<'a> Diagnosis for CatalogCheck<'a> {
    type Case<'s> = CatalogCase<'a>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let profile = self.catalog.require_scan(scan)?;
        if !self.catalog.available {
            return Ok(Vec::new());
        }
        let base = self.catalog.base;
        let fields = base.fields();
        let Ok(server) = profile.server_policy(&fields.server) else {
            return Ok(Vec::new());
        };
        let catalog = &self.catalog.review;
        let reading = self.catalog.reading;
        let index = |position: usize| &fields.indexes[position];
        let table_kind = |i: &SearchIndex<'_>| {
            base.table(i.index.schema.as_str(), i.index.table.as_str()).and_then(|table| table.kind.as_deref())
        };
        let cleanup = |position: usize| {
            let row = &catalog.rows[position];
            row.reversible_cleanup(profile, server, table_kind(row))
        };
        Ok(match self.rule {
            CatalogRule::Duplicate => catalog
                .covered()
                .iter()
                .copied()
                .map(|(a, b)| {
                    let (index, keeper) = (index(a), index(b));
                    let row = &catalog.rows[a];
                    let exact = row.same_keys(&catalog.rows[b]);
                    duplicate::decide(DuplicateIndex::new(
                        index,
                        keeper,
                        exact,
                        row.drop_sql(profile, table_kind(row)),
                        catalog.usage,
                    ))
                    .map_case(CatalogCase::Duplicate)
                })
                .collect(),
            CatalogRule::Overlapping => catalog
                .overlapping()
                .into_iter()
                .map(|(a, b)| {
                    let (index, wider) = (index(a), index(b));
                    overlap::decide(OverlappingIndex::new(
                        index,
                        wider,
                        catalog.backing_foreign_key(a),
                        reading.period,
                        cleanup(a),
                    ))
                    .map_case(CatalogCase::Overlapping)
                })
                .collect(),
            CatalogRule::OverIndexed => overindexed::cases(base, profile, reading, catalog, cleanup)
                .into_iter()
                .map(|case| case.map_case(CatalogCase::OverIndexed))
                .collect(),
            CatalogRule::Unused => unused::cases(base, profile, reading, catalog, cleanup)
                .into_iter()
                .map(|case| case.map_case(CatalogCase::Unused))
                .collect(),
        })
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        match case {
            CatalogCase::Duplicate(case) => case.verdict,
            CatalogCase::Overlapping(case) => case.verdict,
            CatalogCase::OverIndexed(case) => case.verdict,
            CatalogCase::Unused(case) => case.verdict,
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        match case {
            CatalogCase::Duplicate(case) => case.words(duplicate::word_duplicate),
            CatalogCase::Overlapping(case) => case.words(overlap::word_overlapping),
            CatalogCase::OverIndexed(case) => case.words(|row| overindexed::word_over_indexed(row, wording.profile())),
            CatalogCase::Unused(case) => case.words(|row| unused::word_unread(row, wording.profile())),
        }
    }
}

culprit_check_kit::diagnose!(CatalogCheck<'_>);

pub(crate) struct IndexCleanup {
    pub(crate) sql: Option<culprit_model::AdviceSql>,
    role: FixActionKind,
}

impl SearchIndex<'_> {
    pub(crate) fn drop_sql(
        &self,
        profile: &culprit_model::Profile,
        table_kind: Option<&str>,
    ) -> Option<culprit_model::AdviceSql> {
        culprit_check_kit::index_findings::drop_index_for_table_in(
            table_kind,
            self.index.schema.as_str(),
            self.index.table.as_str(),
            self.index.name.as_str(),
            profile,
        )
    }

    /// Prefer a reversible action on an enabled index whenever the admitted server supports it.
    pub(crate) fn reversible_cleanup(
        &self,
        profile: &culprit_model::Profile,
        server: culprit_model::ServerPolicyInput<'_>,
        table_kind: Option<&str>,
    ) -> IndexCleanup {
        if !self.index.is_disabled
            && let Some(sql) = profile.hide_index(
                server,
                self.index.schema.as_str(),
                self.index.table.as_str(),
                self.index.name.as_str(),
            )
        {
            IndexCleanup { sql: Some(sql), role: FixActionKind::AlterIndex }
        } else {
            IndexCleanup { sql: self.drop_sql(profile, table_kind), role: FixActionKind::DropIndex }
        }
    }
}

pub fn index_subject_key(index: &IndexStat) -> String {
    format!("{}.{}.{}", index.schema, index.table, index.name)
}

fn subject(kind: SubjectKind, name: &str) -> Subject {
    Subject { kind, name: name.to_owned() }
}

fn set_label(words: &mut Words, label: String) {
    words.impact_label = label;
    words.impact_label_key.clear();
}

fn source_established(scan: &Scan<'_>, source: &str) -> bool {
    source_outcome(&scan.base().fields().sources, source)
        .is_some_and(|outcome| matches!(outcome.state, SourceState::Collected | SourceState::Empty))
}

fn has_index_catalog(scan: &Scan<'_>) -> bool {
    let relevant = ["tables", "indexes", "foreign_keys", "columns", "catalog"];
    let sources = &scan.base().fields().sources;
    !scan.engine().spec().requires_sharding_for_index_catalog()
        && relevant.iter().all(|source| {
            source_outcome(sources, source)
                .is_none_or(|outcome| !matches!(outcome.state, SourceState::Partial | SourceState::Unavailable))
        })
        && (source_established(scan, "catalog")
            || (source_established(scan, "tables") && source_established(scan, "indexes")))
}

fn has_index_history(_: &Scan<'_>) -> bool {
    false
}

fn has_table_writes(scan: &Scan<'_>) -> bool {
    let tables = &scan.base().fields().tables;
    !tables.is_empty() && tables.iter().all(|table| table.inserts.is_some())
}

fn counter_rate_basis(measured: bool, days: f64) -> culprit_check_kit::evidence::RateBasis {
    use culprit_check_kit::evidence::RateBasis;
    if measured { RateBasis::CounterHours(days * 24.0) } else { RateBasis::ObservedTotal }
}

fn shared_cleanup_role<'a>(mut actions: impl Iterator<Item = &'a IndexCleanup>) -> Option<FixActionKind> {
    let first = actions.next()?;
    first.sql.as_ref()?;
    actions.all(|action| action.sql.is_some() && action.role == first.role).then_some(first.role)
}

fn cleanup_script(actions: &[IndexCleanup], profile: &culprit_model::Profile) -> Option<culprit_model::SuggestedSql> {
    let syntax = profile.dialect().advice_syntax()?;
    let statements = actions.iter().map(|action| action.sql.clone()).collect::<Option<Vec<_>>>()?;
    culprit_model::AdviceSql::join(statements, syntax.newline).map(Into::into)
}

fn definitions(list: &[&IndexStat]) -> Option<String> {
    let statements: Vec<_> = list.iter().filter_map(|row| row.definition.as_deref()).collect();
    (!statements.is_empty()).then(|| statements.join(";\n") + ";")
}
