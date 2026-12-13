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

pub mod catalog;
mod duplicate;
pub mod filter_groups;
pub mod filtered_scan;
pub mod foreign_keys;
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

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CounterReading {
    pub period: CounterPeriod,
    pub days: Option<f64>,
    pub say_per_day: bool,
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CatalogFacts<'a> {
    pub catalog_available: bool,
    pub layouts: Vec<KeyLayout<'a>>,
    pub usage: Usage,
    pub reading: CounterReading,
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

pub struct CatalogCheck<'a> {
    base: &'a SnapshotBase,
    facts: Contributed<CatalogFacts<'a>>,
    rule: CatalogRule,
    declaration: CheckDecl,
}

impl<'a> CatalogCheck<'a> {
    pub fn bind(
        base: &'a SnapshotBase,
        facts: Contributed<CatalogFacts<'a>>,
        rule: CatalogRule,
        id: culprit_model::CheckId,
    ) -> Self {
        Self { base, facts, rule, declaration: rule.declaration(id) }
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
        if !std::ptr::eq(scan.base(), self.base) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let facts = scan.contribution(&self.facts)?;
        let fields = self.base.fields();
        if facts.layouts.len() != fields.indexes.len() {
            return Err(EngineRefusal::InvalidSource.into());
        }
        if !facts.catalog_available {
            return Ok(Vec::new());
        }
        let profile = scan.engine().spec();
        let Ok(server) = profile.server_policy(&fields.server) else {
            return Ok(Vec::new());
        };
        let rows: Vec<_> = fields
            .indexes
            .iter()
            .zip(&facts.layouts)
            .map(|(index, layout)| SearchIndex::from_catalog(index, *layout))
            .collect();
        let catalog = CatalogReview::new(rows, &fields.foreign_keys, facts.usage, fields.taken_at.as_str(), profile);
        let index = |position: usize| &fields.indexes[position];
        let table_kind =
            |i: &SearchIndex<'_>| self.base.table(i.schema, i.table).and_then(|table| table.kind.as_deref());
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
                        facts.usage,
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
                        facts.reading.period,
                        cleanup(a),
                    ))
                    .map_case(CatalogCase::Overlapping)
                })
                .collect(),
            CatalogRule::OverIndexed => overindexed::cases(self.base, profile, facts, &catalog, cleanup)
                .into_iter()
                .map(|case| case.map_case(CatalogCase::OverIndexed))
                .collect(),
            CatalogRule::Unused => unused::cases(self.base, profile, facts, &catalog, cleanup)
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
            self.schema,
            self.table,
            self.name,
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
        if !self.disabled
            && let Some(sql) = profile.hide_index(server, self.schema, self.table, self.name)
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
