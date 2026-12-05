//! Portable index diagnoses with the native scope and access layout supplied by the admitted host.
use culprit_check_kit::index_findings::{IndexCase, IndexDecision, IndexMetric};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Scan, ScoreBasis, Verdict, Wording, Words,
    severity_score,
};
use culprit_model::catalog::{ForeignKey, IndexStat};
use culprit_model::coverage::source_outcome;
use culprit_model::finding::{CatalogObjectRef, Category, Confidence, FixActionKind, Subject, SubjectKind};
use culprit_model::i18n::{CatalogKey, Message};
use culprit_model::{
    Capability, EngineOwners, EngineRefusal, Fix, Result, Severity, SnapshotBase, SourceState, Unit, format, key,
    message, t,
};

pub mod catalog;
mod duplicate;
pub mod filter_groups;
pub mod filtered_scan;
pub mod foreign_keys;
pub mod overindexed;
mod overlap;
pub mod scan_heavy;
pub mod unused;
pub mod wording;

use catalog::{KeyLayout, SearchIndex, Usage};
use duplicate::DuplicateIndex;
use overlap::OverlappingIndex;

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CounterPeriod {
    pub start: CatalogKey<'static>,
    pub days: Option<f64>,
}

impl CounterPeriod {
    pub fn say(self) -> String {
        let since = Message::catalog(self.start, &[]).render();
        match self.days {
            Some(days) if days >= 2.0 => t!("support.since.days", days = format::days_counted(days), since = since),
            Some(days) if days * 24.0 < 1.0 => {
                t!("support.since.minutes", n = (days * 24.0 * 60.0).round().max(1.0), since = since)
            }
            Some(days) => t!("support.since.hours", n = (days * 24.0).round(), since = since),
            None => since,
        }
    }

    pub fn how_many(self, total: f64, days: f64, noun: &str, per_day: bool) -> String {
        let counted = |n| culprit_model::i18n::t(noun, &[("n", culprit_model::i18n::Arg::Number(n))]);
        if per_day {
            let rate = total / days;
            t!("common.how_many.per_day", count = format::count(rate), noun = counted(rate.round()))
        } else {
            t!("common.how_many.since", count = format::count(total), noun = counted(total), since = self.say())
        }
    }
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CatalogFacts<'a> {
    pub catalog_available: bool,
    pub layouts: Vec<KeyLayout<'a>>,
    pub usage: Usage,
    pub period: CounterPeriod,
    pub rate_days: Option<f64>,
    pub describe_rate: bool,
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
        let server = profile.server_policy(&fields.server);
        let taken_at = scan.taken_at().as_str();
        let rows: Vec<_> = fields
            .indexes
            .iter()
            .zip(&facts.layouts)
            .map(|(index, layout)| SearchIndex::from_catalog(index, *layout))
            .collect();
        let redundant =
            catalog::redundant(&rows, facts.usage, taken_at, profile.supports_vacuum_and_not_valid_constraints());
        let index = |position: usize| &fields.indexes[position];
        let drop = |i: &IndexStat| {
            let kind = self.base.table(&i.schema, &i.table).and_then(|table| table.kind.as_deref());
            profile.table_dialect(kind).drop_index(&i.schema, &i.table, &i.name)
        };
        let cleanup = |i: &IndexStat| {
            if !i.is_disabled
                && let Some(sql) = profile.hide_index(server, &i.schema, &i.table, &i.name)
            {
                IndexCleanup { sql, role: FixActionKind::AlterIndex }
            } else {
                IndexCleanup { sql: drop(i), role: FixActionKind::DropIndex }
            }
        };
        let matching_fk = |position| backs_foreign_key(&fields.foreign_keys, index(position), facts.layouts[position]);
        Ok(match self.rule {
            CatalogRule::Duplicate => redundant
                .into_iter()
                .map(|(a, b)| {
                    let (index, keeper) = (index(a), index(b));
                    let exact = rows[a].same_keys(&rows[b]);
                    duplicate::decide(DuplicateIndex::new(index, keeper, exact, drop(index), facts.usage))
                        .map_case(CatalogCase::Duplicate)
                })
                .collect(),
            CatalogRule::Overlapping => catalog::overlapping(&rows, facts.usage, taken_at, &redundant)
                .into_iter()
                .map(|(a, b)| {
                    let (index, wider) = (index(a), index(b));
                    overlap::decide(OverlappingIndex::new(index, wider, matching_fk(a), facts.period, cleanup(index)))
                        .map_case(CatalogCase::Overlapping)
                })
                .collect(),
            CatalogRule::OverIndexed => overindexed::cases(self.base, profile, facts, &rows, &redundant, cleanup)
                .into_iter()
                .map(|case| case.map_case(CatalogCase::OverIndexed))
                .collect(),
            CatalogRule::Unused => unused::cases(self.base, profile, facts, &rows, &redundant, cleanup)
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

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        match case {
            CatalogCase::Duplicate(case) => case.words(duplicate::word_duplicate),
            CatalogCase::Overlapping(case) => case.words(overlap::word_overlapping),
            CatalogCase::OverIndexed(case) => case.words(overindexed::word_over_indexed),
            CatalogCase::Unused(case) => case.words(unused::word_unread),
        }
    }
}

culprit_check_kit::diagnose!(CatalogCheck<'_>);

struct IndexCleanup {
    sql: String,
    role: FixActionKind,
}

pub fn backs_foreign_key<'a>(
    keys: &'a [ForeignKey],
    index: &IndexStat,
    layout: KeyLayout<'_>,
) -> Option<&'a ForeignKey> {
    let leading = index.key_names();
    keys.iter().find(|fk| {
        fk.schema.eq_ignore_ascii_case(&index.schema)
            && fk.table.eq_ignore_ascii_case(&index.table)
            && !fk.columns.is_empty()
            && layout.can_seek(&fk.columns)
            && leading.len() >= fk.columns.len()
            && same_columns(&leading[..fk.columns.len()], &fk.columns)
    })
}

fn same_columns(a: &[&str], b: &[String]) -> bool {
    a.iter().all(|a| b.iter().any(|b| a.eq_ignore_ascii_case(b)))
        && b.iter().all(|b| a.iter().any(|a| a.eq_ignore_ascii_case(b)))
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
    !scan.engine().spec().requires_docdb_sharding_for_index_catalog()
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
    let role = actions.next()?.role;
    actions.all(|action| action.role == role).then_some(role)
}

fn definitions(list: &[&IndexStat]) -> Option<String> {
    let statements: Vec<_> = list.iter().filter_map(|row| row.definition.as_deref()).collect();
    (!statements.is_empty()).then(|| statements.join(";\n") + ";")
}
