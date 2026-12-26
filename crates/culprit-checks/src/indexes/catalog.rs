//! Catalog key comparisons over the recorded access shape and observation window.
use culprit_check_kit::evidence::absence_is_supported;
pub use culprit_check_kit::index_definition::KeyLayout;
use culprit_check_kit::index_definition::{IndexDefinitionMatch, RedactedFilterComparison, compare_index_definition};
use culprit_check_kit::index_findings::links::{CatalogLinks, index_subject_key, invalid_subject_key};
use culprit_check_kit::index_findings::unread_so_far;
pub(super) use culprit_check_kit::index_findings::{age_days, justified_by_reads, too_new};
use culprit_model::FindingId;
use culprit_model::catalog::{ForeignKey, IndexStat, IndexUsageScope};
use culprit_model::{EngineOwners, Profile, t};
use std::sync::OnceLock;

/// A borrowed catalog row and its independently admitted layout. The row owns
/// the predicate proof used for duplicate and redundant index comparisons.
#[derive(Clone, Copy)]
pub struct SearchIndex<'a> {
    pub index: &'a IndexStat,
    pub layout: KeyLayout<'a>,
}

impl<'a> SearchIndex<'a> {
    pub fn from_catalog(index: &'a IndexStat, layout: KeyLayout<'a>) -> Self {
        Self { index, layout }
    }

    pub fn fits_filter(&self, grammar: &culprit_model::GrammarProfile, statement: (&str, &str)) -> bool {
        culprit_check_kit::index_filter::fits_index_filter_parts(
            grammar,
            &self.index.table,
            self.index.filter.as_deref(),
            self.index.filter_facts.as_ref(),
            &[statement],
        )
    }

    pub(super) fn leads_with(&self, equality: &[String], wanted: &[String]) -> bool {
        self.index.columns.len() >= wanted.len()
            && self.layout.can_seek(equality)
            && culprit_check_kit::index_findings::same_key_set(self.keys().take(wanted.len()), wanted)
    }

    pub(super) fn leads_foreign_key(&self, fk: &ForeignKey) -> bool {
        self.index.schema.eq_ignore_ascii_case(&fk.schema)
            && self.index.table.eq_ignore_ascii_case(&fk.table)
            && !fk.columns.is_empty()
            && self.leads_with(&fk.columns, &fk.columns)
    }

    /// A known catalog difference is conclusive even if one layout is unavailable.
    /// Without both distribution declarations a layout mismatch alone is inconclusive.
    pub(crate) fn compare_definition(
        &self,
        other: &Self,
        grammar: &culprit_model::dialect::GrammarProfile,
        mode: RedactedFilterComparison,
    ) -> IndexDefinitionMatch {
        let layout = match (self.layout, other.layout) {
            (a, b) if a.same(b) => IndexDefinitionMatch::Same,
            (KeyLayout::HashGroup(_), KeyLayout::HashGroup(_)) => IndexDefinitionMatch::Different,
            _ => IndexDefinitionMatch::Unknown,
        };
        compare_index_definition(grammar, &self.index.into(), &other.index.into(), layout, mode)
    }

    pub fn same_keys(&self, other: &Self) -> bool {
        self.index.columns.len() == other.index.columns.len() && self.matches_prefix(other)
    }

    fn matches_prefix(&self, other: &Self) -> bool {
        self.index.columns.iter().zip(&other.index.columns).all(|(a, b)| a.eq_ignore_ascii_case(b))
            && self.same_opclasses(other, self.index.columns.len())
    }

    pub fn same_opclasses(&self, other: &Self, prefix: usize) -> bool {
        self.layout.same(other.layout) && (0..prefix).all(|i| self.opclass(i).eq_ignore_ascii_case(other.opclass(i)))
    }

    fn opclass(&self, position: usize) -> &str {
        self.index.opclasses.as_deref().and_then(|classes| classes.get(position)).map_or("", |class| class.trim())
    }

    pub(crate) fn identity(&self) -> (&str, &str, &str) {
        (self.index.schema.as_str(), self.index.table.as_str(), self.index.name.as_str())
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &str> + Clone {
        self.index.columns.iter().map(|column| culprit_model::dialect::strip_direction(column))
    }

    fn comparable(&self, keeper: &Self) -> bool {
        // One catalog spells a table one way, and two tables can differ in case only.
        keeper.index.schema == self.index.schema
            && keeper.index.table == self.index.table
            && keeper.index.name != self.index.name
            && !keeper.index.is_disabled
            && !keeper.index.may_be_building()
            && !keeper.index.is_clustered
            && keeper.index.kind == self.index.kind
            && keeper.index.same_filter(self.index)
    }

    fn preferred_drop(&self, keeper: &Self) -> bool {
        if keeper.index.is_unique || keeper.index.is_primary_key || keeper.index.is_exclusion {
            return true;
        }
        let (reads, kept_reads) = (self.index.reads.unwrap_or(0.0), keeper.index.reads.unwrap_or(0.0));
        if reads != kept_reads {
            return reads < kept_reads;
        }
        self.index.name > keeper.index.name
    }

    fn redundant_to(&self, keeper: &Self) -> bool {
        if keeper.index.columns.len() < self.index.columns.len() {
            return false;
        }
        let hash = |i: &Self| i.index.kind.to_ascii_lowercase().contains("hash");
        if (hash(self) || hash(keeper)) && keeper.index.columns.len() != self.index.columns.len() {
            return false;
        }
        self.matches_prefix(keeper)
            && self.index.include.iter().all(|column| {
                keeper
                    .keys()
                    .chain(keeper.index.include.iter().map(String::as_str))
                    .any(|held| held.eq_ignore_ascii_case(column))
            })
    }
}

/// Scope and age of the index counters, supplied by the admitted owner.
#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Usage {
    /// Whose reads the counters hold. Nothing can be said about reads while that is unknown.
    pub scope: Option<IndexUsageScope>,
    pub watched_days: Option<f64>,
}
impl Usage {
    /// Whether no server can have read an index without these counters showing it.
    pub fn counts_every_reader(self) -> bool {
        self.scope == Some(IndexUsageScope::AllReadMembers)
    }

    /// The counting period, with where it was counted when that wasn't everywhere.
    pub(crate) fn say(self, since: &str) -> String {
        if self.counts_every_reader() {
            return since.to_owned();
        }
        t!("check.unused_index.counted_on", scope = self.place(), since = since)
    }

    /// The keyword the texts choose the place by. A text about every server names none.
    pub(crate) fn place(self) -> &'static str {
        match self.scope {
            Some(IndexUsageScope::AllReadMembers) => "all",
            Some(IndexUsageScope::ObservedMembers) => "nodes",
            Some(IndexUsageScope::ConnectedMember) | None => "server",
        }
    }

    pub fn covers_week(self) -> bool {
        absence_is_supported(self.watched_days)
    }

    /// Nothing can have read it: every server that serves reads was counted, and none did.
    pub fn proves_unused(self, index: &IndexStat, taken_at: &str) -> bool {
        self.counts_every_reader() && self.unread(index, taken_at)
    }

    /// Nobody read it where the reads were counted. One week of observations and an old enough index are required
    /// for absence. A key, constraint or storage index remains necessary even with no reads.
    pub fn unread(self, index: &IndexStat, taken_at: &str) -> bool {
        self.scope.is_some()
            && unread_so_far(index) == Some(true)
            && match index.unread_days {
                Some(days) => absence_is_supported(Some(days)),
                None => self.covers_week() && !too_new(index, taken_at),
            }
    }
}

/// The diagnosis that owns a finding link can differ from the recommended action.
#[derive(Clone, Copy)]
pub(crate) enum IndexFinding {
    Duplicate,
    Overlapping,
    Unused,
    Invalid,
}

pub(crate) fn finding_links(findings: &[impl crate::refine::RefinableFinding]) -> CatalogLinks<'_> {
    CatalogLinks::new(findings.iter().map(|finding| (&finding.finding().id, finding.facts())))
}

impl IndexFinding {
    pub(crate) fn link(self, links: &CatalogLinks<'_>, row: &IndexStat) -> Option<FindingId> {
        let (declaration, key) = match self {
            Self::Duplicate => (&super::duplicate::DECLARATION, index_subject_key(row)),
            Self::Overlapping => (&super::overlap::DECLARATION, index_subject_key(row)),
            Self::Unused => (&super::unused::DECLARATION, super::unused::unread_subject_key(&row.schema, &row.table)),
            Self::Invalid => (&super::unused::DECLARATION, invalid_subject_key(&index_subject_key(row))),
        };
        links.index(FindingId::new(&declaration.id, &key).ok()?, row)
    }
}

/// One catalog and observation window determine all comparisons. Overlap and unused-index
/// decisions exclude the same covered indexes that the duplicate diagnosis identifies.
pub struct CatalogReview<'a> {
    pub(crate) rows: Vec<SearchIndex<'a>>,
    pub(crate) usage: Usage,
    pub(crate) taken_at: &'a str,
    pub(crate) profile: &'a Profile,
    pub(crate) foreign_keys: &'a [ForeignKey],
    covered: OnceLock<Vec<(usize, usize)>>,
}

impl<'a> CatalogReview<'a> {
    pub fn new(
        rows: Vec<SearchIndex<'a>>,
        foreign_keys: &'a [ForeignKey],
        usage: Usage,
        taken_at: &'a str,
        profile: &'a Profile,
    ) -> Self {
        Self { rows, usage, taken_at, profile, foreign_keys, covered: OnceLock::new() }
    }

    /// The four catalog diagnoses share one comparison for this observation.
    /// Checking the scan identity and coverage comes before that quadratic pass.
    pub fn covered(&self) -> &[(usize, usize)] {
        self.covered.get_or_init(|| {
            redundant(&self.rows, self.usage, self.taken_at, self.profile.supports_vacuum_and_not_valid_constraints())
        })
    }

    pub fn overlapping(&self) -> Vec<(usize, usize)> {
        overlapping(&self.rows, self.usage, self.taken_at, self.covered())
    }

    pub(crate) fn unused(&self) -> Vec<usize> {
        unused(&self.rows, self.usage, self.taken_at, self.covered(), |position| {
            self.foreign_keys_need_an_index() && self.backing_foreign_key(position).is_some()
        })
    }

    /// Whether the server refuses to drop the last index that a foreign key rests on.
    pub(super) fn foreign_keys_need_an_index(&self) -> bool {
        self.profile.foreign_key_requires_backing_index()
    }

    pub(crate) fn backing_foreign_key(&self, position: usize) -> Option<&'a ForeignKey> {
        if self.foreign_keys.is_empty() {
            return None;
        }
        let index = &self.rows[position];
        self.foreign_keys.iter().find(|fk| index.leads_foreign_key(fk))
    }
}

fn redundant(rows: &[SearchIndex<'_>], usage: Usage, taken_at: &str, compare_invalid: bool) -> Vec<(usize, usize)> {
    let mut pairs = Vec::new();
    for (a, row) in rows.iter().enumerate() {
        if row.index.is_primary_key
            || row.index.is_exclusion
            || (row.index.is_unique && !(compare_invalid && row.index.is_disabled))
            || row.index.is_clustered
            || (row.index.is_disabled && !compare_invalid)
            || row.index.may_be_building()
            || row.index.columns.is_empty()
            || row.index.partition_of.is_some()
        {
            continue;
        }
        let keeper = rows
            .iter()
            .enumerate()
            .filter(|(_, other)| row.comparable(other))
            .filter(|(_, other)| !row.index.is_unique || (other.index.is_unique && row.same_keys(other)))
            .find(|(_, other)| {
                row.redundant_to(other) && (row.index.is_disabled || !row.same_keys(other) || row.preferred_drop(other))
            })
            .filter(|(_, other)| !(usage.proves_unused(other.index, taken_at) && takes_over_reads(row, usage)));
        if let Some((b, _)) = keeper {
            pairs.push((a, b));
        }
    }
    pairs
}

fn overlapping(
    rows: &[SearchIndex<'_>],
    usage: Usage,
    taken_at: &str,
    redundant: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    if usage.scope.is_none() || !usage.covers_week() {
        return Vec::new();
    }
    let mut pairs = Vec::new();
    let mut reported = std::collections::HashSet::new();
    for (a, row) in rows.iter().enumerate() {
        let redundant = redundant.iter().any(|(position, keeper)| {
            let other = &rows[*position];
            row.identity() == other.identity()
                || (row.identity() == rows[*keeper].identity() && takes_over_reads(other, usage))
        });
        if !justified_by_reads(row.index)
            || row.index.filter.is_some()
            || redundant
            || usage.unread(row.index, taken_at)
            || too_new(row.index, taken_at)
        {
            continue;
        }
        let (Some(lead), Some(reads)) = (row.keys().next(), row.index.reads) else { continue };
        let keeper = rows
            .iter()
            .enumerate()
            .filter(|(_, other)| row.comparable(other) && row.layout.same(other.layout) && !row.same_keys(other))
            .filter(|(_, other)| other.keys().next().is_some_and(|key| key.eq_ignore_ascii_case(lead)))
            .filter(|(_, other)| row.keys().all(|key| other.keys().any(|held| held.eq_ignore_ascii_case(key))))
            .filter(|(_, other)| other.index.reads.is_some_and(|r| r >= 1000.0 && reads * 100.0 <= r))
            .max_by(|(_, x), (_, y)| x.index.reads.unwrap_or(0.0).total_cmp(&y.index.reads.unwrap_or(0.0)));
        if let Some((b, _)) = keeper
            && reported.insert(row.identity())
        {
            pairs.push((a, b));
        }
    }
    pairs
}

/// Whether the index that replaces this one gets its reads. Another server may read what nobody read here.
fn takes_over_reads(replaced: &SearchIndex<'_>, usage: Usage) -> bool {
    !replaced.index.is_disabled
        && (!usage.counts_every_reader() || replaced.index.reads.is_some_and(|reads| reads > 0.0))
}

fn unused(
    rows: &[SearchIndex<'_>],
    usage: Usage,
    taken_at: &str,
    redundant: &[(usize, usize)],
    required_by_constraint: impl Fn(usize) -> bool,
) -> Vec<usize> {
    rows.iter()
        .enumerate()
        .filter(|(i, row)| {
            usage.unread(row.index, taken_at)
                && !redundant.iter().any(|(position, keeper)| {
                    let other = &rows[*position];
                    row.identity() == other.identity()
                        || (row.identity() == rows[*keeper].identity() && takes_over_reads(other, usage))
                })
                && !required_by_constraint(*i)
        })
        .map(|(i, _)| i)
        .collect()
}

#[cfg(test)]
mod tests;
