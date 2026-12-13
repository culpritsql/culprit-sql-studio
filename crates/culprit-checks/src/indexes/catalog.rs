//! Catalog key comparisons over the recorded access shape and observation window.
use culprit_model::catalog::{ForeignKey, IndexFilterFacts, IndexStat};
use culprit_model::{EngineOwners, IndexState, Profile, format::epoch_seconds};
use std::sync::OnceLock;

/// Both an index and the counters watching it must have existed for a week before absence is evidence.
const MIN_INDEX_DAYS: f64 = 7.0;

/// Which leading keys must all be bound by equality before an ordered suffix can be used.
/// A layout the source did not establish cannot prove equivalence or a seek.
#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum KeyLayout<'a> {
    Ordered,
    HashGroup(&'a [String]),
    Unknown,
}

impl KeyLayout<'_> {
    pub fn same(self, other: Self) -> bool {
        match (self, other) {
            (Self::Ordered, Self::Ordered) => true,
            (Self::HashGroup(a), Self::HashGroup(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.eq_ignore_ascii_case(b))
            }
            _ => false,
        }
    }

    pub fn can_seek(self, equality: &[String]) -> bool {
        match self {
            Self::Ordered => true,
            Self::HashGroup(keys) => keys.iter().all(|key| equality.iter().any(|e| e.eq_ignore_ascii_case(key))),
            Self::Unknown => false,
        }
    }
}

/// The shared comparison input borrows catalog fields. It contains no native index or snapshot.
pub struct SearchIndex<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub columns: &'a [String],
    pub include: &'a [String],
    pub opclasses: Option<&'a [String]>,
    pub filter: Option<&'a str>,
    pub filter_facts: Option<&'a IndexFilterFacts>,
    pub layout: KeyLayout<'a>,
    pub unique: bool,
    pub primary: bool,
    pub clustered: bool,
    pub disabled: bool,
    pub partition: bool,
    pub reads: Option<f64>,
    pub writes: Option<f64>,
    pub maintained: Option<bool>,
    pub state: Option<IndexState>,
    pub size: Option<f64>,
    pub created: Option<&'a str>,
}

impl<'a> SearchIndex<'a> {
    pub fn from_catalog(row: &'a IndexStat, layout: KeyLayout<'a>) -> Self {
        Self {
            schema: &row.schema,
            table: &row.table,
            name: &row.name,
            kind: &row.kind,
            columns: &row.columns,
            include: &row.include,
            opclasses: row.opclasses.as_deref(),
            filter: row.filter.as_deref(),
            filter_facts: row.filter_facts.as_ref(),
            layout,
            unique: row.is_unique,
            primary: row.is_primary_key,
            clustered: row.is_clustered,
            disabled: row.is_disabled,
            partition: row.partition_of.is_some(),
            reads: row.reads,
            writes: row.writes,
            maintained: row.maintained,
            state: row.state,
            size: row.size_bytes,
            created: row.created_at_latest.as_deref(),
        }
    }

    /// Equality columns may occur in any order in the prefix. A hash group
    /// must have every member bound before the ordered suffix can be sought.
    pub(super) fn leads_with(&self, equality: &[String], wanted: &[String]) -> bool {
        self.columns.len() >= wanted.len()
            && self.layout.can_seek(equality)
            && same_key_set(self.keys().take(wanted.len()), wanted)
    }

    pub(super) fn leads_foreign_key(&self, fk: &ForeignKey) -> bool {
        self.schema.eq_ignore_ascii_case(&fk.schema)
            && self.table.eq_ignore_ascii_case(&fk.table)
            && !fk.columns.is_empty()
            && self.leads_with(&fk.columns, &fk.columns)
    }

    pub fn same_keys(&self, other: &Self) -> bool {
        self.columns.len() == other.columns.len() && self.matches_prefix(other)
    }

    fn matches_prefix(&self, other: &Self) -> bool {
        self.columns.iter().zip(other.columns).all(|(a, b)| a.eq_ignore_ascii_case(b))
            && self.same_opclasses(other, self.columns.len())
    }

    pub fn same_opclasses(&self, other: &Self, prefix: usize) -> bool {
        self.layout.same(other.layout) && (0..prefix).all(|i| self.opclass(i).eq_ignore_ascii_case(other.opclass(i)))
    }

    fn opclass(&self, position: usize) -> &str {
        self.opclasses.and_then(|classes| classes.get(position)).map_or("", |class| class.trim())
    }

    fn same_filter(&self, other: &Self) -> bool {
        match (self.filter_facts, other.filter_facts) {
            (Some(a), Some(b)) => a.fingerprint == b.fingerprint,
            (None, None) => self.filter == other.filter,
            _ => false,
        }
    }

    pub fn age_days(&self, taken_at: &str) -> Option<f64> {
        Some(((epoch_seconds(taken_at)? - epoch_seconds(self.created?)?) / 86_400.0).max(0.0))
    }

    pub fn too_new(&self, taken_at: &str) -> bool {
        self.age_days(taken_at).is_some_and(|age| age < MIN_INDEX_DAYS)
    }

    pub(crate) fn identity(&self) -> (&str, &str, &str) {
        (self.schema, self.table, self.name)
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &str> + Clone {
        self.columns.iter().map(|column| culprit_model::dialect::strip_direction(column))
    }

    fn comparable(&self, keeper: &Self) -> bool {
        keeper.schema.eq_ignore_ascii_case(self.schema)
            && keeper.table.eq_ignore_ascii_case(self.table)
            && keeper.name != self.name
            && !keeper.disabled
            && !keeper.clustered
            && keeper.kind == self.kind
            && keeper.same_filter(self)
    }

    fn preferred_drop(&self, keeper: &Self) -> bool {
        if keeper.unique || keeper.primary {
            return true;
        }
        let (reads, kept_reads) = (self.reads.unwrap_or(0.0), keeper.reads.unwrap_or(0.0));
        if reads != kept_reads {
            return reads < kept_reads;
        }
        self.name > keeper.name
    }

    fn redundant_to(&self, keeper: &Self) -> bool {
        if keeper.columns.len() < self.columns.len() {
            return false;
        }
        let hash = |i: &Self| i.kind.to_ascii_lowercase().contains("hash");
        if (hash(self) || hash(keeper)) && keeper.columns.len() != self.columns.len() {
            return false;
        }
        self.matches_prefix(keeper)
            && self.include.iter().all(|column| {
                keeper
                    .keys()
                    .chain(keeper.include.iter().map(String::as_str))
                    .any(|held| held.eq_ignore_ascii_case(column))
            })
    }
}

/// Compare borrowed key names without allocating sorted copies of both sets.
pub(super) fn same_key_set<'a>(left: impl Iterator<Item = &'a str> + Clone, right: &[String]) -> bool {
    left.clone().all(|l| right.iter().any(|r| r.eq_ignore_ascii_case(l)))
        && right.iter().all(|r| left.clone().any(|l| l.eq_ignore_ascii_case(r)))
}

/// Scope and age of the index counters, supplied by the admitted owner.
#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Usage {
    pub all_read_members: bool,
    pub watched_days: Option<f64>,
}
impl Usage {
    pub fn covers_week(self) -> bool {
        self.watched_days.is_some_and(|d| d >= MIN_INDEX_DAYS)
    }

    pub fn proves_unused(self, row: &SearchIndex<'_>, taken_at: &str) -> bool {
        !row.primary
            && !row.unique
            && !row.clustered
            && !row.disabled
            && !row.partition
            && self.all_read_members
            && self.covers_week()
            && row.reads == Some(0.0)
            && row.size.unwrap_or(0.0) >= 64.0 * 1024.0
            && !row.too_new(taken_at)
    }
}

/// The diagnosis that owns a finding link can differ from the recommended action.
#[derive(Clone, Copy)]
pub enum IndexFinding {
    Duplicate,
    Overlapping,
    Unused,
    Invalid,
}

/// One catalog and observation window determine all comparisons. Overlap and unused-index
/// decisions exclude the same covered indexes that the duplicate diagnosis identifies.
pub struct CatalogReview<'a> {
    pub(crate) rows: Vec<SearchIndex<'a>>,
    pub(crate) usage: Usage,
    pub(crate) taken_at: &'a str,
    pub(crate) profile: &'a Profile,
    foreign_keys: &'a [ForeignKey],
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
        let required = self.profile.foreign_key_requires_backing_index();
        unused(&self.rows, self.usage, self.taken_at, self.covered(), |position| {
            required && self.backing_foreign_key(position).is_some()
        })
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
        if row.primary
            || (row.unique && !(compare_invalid && row.disabled))
            || row.clustered
            || (row.disabled && !compare_invalid)
            || row.columns.is_empty()
            || row.partition
        {
            continue;
        }
        let keeper = rows
            .iter()
            .enumerate()
            .filter(|(_, other)| row.comparable(other))
            .filter(|(_, other)| !row.unique || (other.unique && row.same_keys(other)))
            .find(|(_, other)| {
                row.redundant_to(other) && (row.disabled || !row.same_keys(other) || row.preferred_drop(other))
            })
            .filter(|(_, other)| {
                row.disabled || !(usage.proves_unused(other, taken_at) && row.reads.is_some_and(|r| r > 0.0))
            });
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
    if !usage.all_read_members || !usage.covers_week() {
        return Vec::new();
    }
    let mut pairs = Vec::new();
    let mut reported = std::collections::HashSet::new();
    for (a, row) in rows.iter().enumerate() {
        let redundant = redundant.iter().any(|(i, _)| rows[*i].identity() == row.identity());
        if row.primary
            || row.unique
            || row.clustered
            || row.disabled
            || row.filter.is_some()
            || row.partition
            || redundant
            || usage.proves_unused(row, taken_at)
            || row.too_new(taken_at)
        {
            continue;
        }
        let (Some(lead), Some(reads)) = (row.keys().next(), row.reads) else { continue };
        let keeper = rows
            .iter()
            .enumerate()
            .filter(|(_, other)| row.comparable(other) && row.layout.same(other.layout) && !row.same_keys(other))
            .filter(|(_, other)| other.keys().next().is_some_and(|key| key.eq_ignore_ascii_case(lead)))
            .filter(|(_, other)| row.keys().all(|key| other.keys().any(|held| held.eq_ignore_ascii_case(key))))
            .filter(|(_, other)| other.reads.is_some_and(|r| r >= 1000.0 && reads * 100.0 <= r))
            .max_by(|(_, x), (_, y)| x.reads.unwrap_or(0.0).total_cmp(&y.reads.unwrap_or(0.0)));
        if let Some((b, _)) = keeper
            && reported.insert(row.identity())
        {
            pairs.push((a, b));
        }
    }
    pairs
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
            usage.proves_unused(row, taken_at)
                && !redundant.iter().any(|(position, _)| {
                    let other = &rows[*position];
                    row.identity() == other.identity()
                })
                && !required_by_constraint(*i)
        })
        .map(|(i, _)| i)
        .collect()
}
