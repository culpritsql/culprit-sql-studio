//! End-of-range policy for engines that declare catalog partition bounds.
use crate::Words;
use culprit_model::catalog::{PartitionExpiryFacts, TableStat, TableStorage};
use culprit_model::time::{parse_clock, seconds};
use culprit_model::{CheckId, Fix, Severity, format, t};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

const EXPIRY_WINDOW_DAYS: f64 = 7.0;
const URGENT_WITHIN_DAYS: f64 = 2.0;

/// The stable family for catalog space and partition findings, shared by checks that identify an expiring tail.
pub static TABLE_CAPACITY_FAMILY: LazyLock<CheckId> =
    LazyLock::new(|| CheckId::parse("table-bloat").expect("declared table capacity finding family"));

/// A range-partitioned table whose last partition ends within a week, or ended within one, with no DEFAULT or MAXVALUE
/// partition to catch what comes after.
#[derive(Clone, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ExpiringPartition {
    pub parent: String,
    pub parts: usize,
    pub last_part: String,
    pub bound_literal: String,
    pub days_remaining: f64,
    pub severity: Severity,
}

/// Native catalog layout and the diagnosis that owns its capacity finding.
#[derive(Clone, Copy)]
pub enum PartitionPolicy {
    SequenceCapacity(PartitionBounds),
    TableBloat(PartitionBounds),
}

impl PartitionPolicy {
    pub fn bounds(self) -> PartitionBounds {
        match self {
            Self::SequenceCapacity(bounds) | Self::TableBloat(bounds) => bounds,
        }
    }
}

#[derive(Clone, Copy)]
pub enum PartitionBounds {
    /// Each child names a parent and has exactly one bound.
    ChildRows(fn(&str) -> Option<&str>),
    /// A parent carries a list of (partition name, upper limit) declarations.
    ParentOptions(fn(&str) -> Option<(&str, &str)>),
}

struct Boundary<'a> {
    row: usize,
    name: &'a str,
    literal: &'a str,
    epoch: f64,
}

impl<'a> Boundary<'a> {
    fn new(row: usize, name: &'a str, literal: &'a str) -> Option<Self> {
        let clock =
            if literal.len() == 10 { parse_clock(&format!("{literal} 00:00:00"))? } else { parse_clock(literal)? };
        // The column may have no time zone. The limit is reported in days, so its own clock is close enough.
        Some(Self { row, name, literal, epoch: seconds(clock.read_as_utc()) })
    }
}

/// A missing bound, a catch-all or a duplicate makes the whole parent's tail unknown.
#[derive(Default)]
struct Inventory<'a> {
    names: BTreeSet<&'a str>,
    last: Option<Boundary<'a>>,
    incomplete: bool,
}

impl<'a> Inventory<'a> {
    fn observe(&mut self, bound: Option<Boundary<'a>>) {
        let Some(bound) = bound.filter(|b| !b.name.is_empty() && self.names.insert(b.name)) else {
            self.incomplete = true;
            return;
        };
        if self.last.as_ref().is_none_or(|last| bound.epoch > last.epoch) {
            self.last = Some(bound);
        }
    }

    fn expiry(self, parent: String, now: f64) -> Option<(usize, ExpiringPartition)> {
        let last = self.last?;
        let days = (last.epoch - now) / 86_400.0;
        if self.incomplete || !(-EXPIRY_WINDOW_DAYS..=EXPIRY_WINDOW_DAYS).contains(&days) {
            return None;
        }
        let expiry = ExpiringPartition::new(parent, self.names.len(), last.name.into(), last.literal.into(), days);
        Some((last.row, expiry))
    }
}

impl PartitionBounds {
    fn observe<'a, S: 'a>(
        self,
        taken_at: &str,
        rows: impl IntoIterator<Item = &'a TableStat<S>>,
        storage: impl Fn(&'a S) -> &'a TableStorage,
    ) -> Vec<(usize, ExpiringPartition)> {
        let Some(now) = format::epoch_seconds(taken_at) else {
            return Vec::new();
        };
        let mut parents: BTreeMap<String, Inventory<'_>> = BTreeMap::new();
        for (row, table) in rows.into_iter().enumerate() {
            let mut bounds =
                table.storage.as_ref().map(&storage).into_iter().flat_map(|s| s.parsed_options().partition_bounds());
            match self {
                Self::ChildRows(parse) => {
                    let Some(name) = table.partition_of.as_deref().filter(|name| !name.is_empty()) else {
                        continue;
                    };
                    let parent = if name.contains('.') || table.schema.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{}.{name}", table.schema)
                    };
                    let upper = bounds.next().and_then(parse).filter(|_| bounds.next().is_none());
                    parents
                        .entry(parent)
                        .or_default()
                        .observe(upper.and_then(|literal| Boundary::new(row, &table.name, literal)));
                }
                Self::ParentOptions(parse) if table.partition_of.is_none() => {
                    let Some(first) = bounds.next() else {
                        continue;
                    };
                    let inventory =
                        parents.entry(table.qualified()).and_modify(|owner| owner.incomplete = true).or_default();
                    for bound in std::iter::once(first).chain(bounds) {
                        inventory.observe(parse(bound).and_then(|(name, literal)| Boundary::new(row, name, literal)));
                    }
                }
                Self::ParentOptions(_) => {}
            }
        }
        parents.into_iter().filter_map(|(parent, inventory)| inventory.expiry(parent, now)).collect()
    }

    /// Keep the exact catalog row which supplied the maximum bound, before the original literals are masked.
    pub fn before_sharing<'a, S: 'a>(
        self,
        taken_at: &str,
        rows: impl IntoIterator<Item = &'a TableStat<S>>,
        storage: impl Fn(&'a S) -> &'a TableStorage,
    ) -> Vec<(usize, PartitionExpiryFacts)> {
        self.observe(taken_at, rows, storage)
            .into_iter()
            .filter_map(|(row, expiry)| {
                let facts = PartitionExpiryFacts {
                    parent: expiry.parent,
                    parts: u32::try_from(expiry.parts).ok()?,
                    last_part: expiry.last_part,
                    ends_on: expiry.bound_literal.get(..10)?.to_owned(),
                    days_remaining: expiry.days_remaining,
                };
                facts.is_valid().then_some((row, facts))
            })
            .collect()
    }

    pub fn expiring(self, snapshot: &culprit_model::SnapshotBase) -> Vec<ExpiringPartition> {
        let fields = snapshot.fields();
        let observed = self.observe(fields.taken_at.as_str(), &fields.tables, |s| s);
        if !observed.is_empty() {
            return observed.into_iter().map(|(_, expiry)| expiry).collect();
        }
        // Shared snapshots retain the date and interval without the original bound literals.
        let mut seen = BTreeSet::new();
        fields
            .tables
            .iter()
            .filter_map(|table| {
                let facts = table.storage.as_ref()?.partition_expiry.as_ref()?;
                if !facts.is_valid() || !seen.insert(&facts.parent) {
                    return None;
                }
                Some(ExpiringPartition::new(
                    facts.parent.clone(),
                    facts.parts as usize,
                    facts.last_part.clone(),
                    facts.ends_on.clone(),
                    facts.days_remaining,
                ))
            })
            .collect()
    }
}

impl ExpiringPartition {
    fn new(parent: String, parts: usize, last_part: String, bound_literal: String, days_remaining: f64) -> Self {
        let severity = if days_remaining <= URGENT_WITHIN_DAYS { Severity::High } else { Severity::Medium };
        Self { parent, parts, last_part, bound_literal, days_remaining, severity }
    }
}

pub fn expiring_partition_words(e: &ExpiringPartition) -> Words {
    let parent = &e.parent;
    let parent_short = parent.rsplit('.').next().unwrap_or(parent);
    let last_part = &e.last_part;
    let bound_literal = &e.bound_literal;
    let bound_date = bound_literal.get(..10).unwrap_or(bound_literal);
    let (parts, days_remaining) = (e.parts, e.days_remaining);
    let mut words = Words::default();
    if days_remaining > 0.0 {
        words.title = t!(
            "check.table_bloat.partition.title.ends",
            parent = parent_short,
            part = last_part,
            date = bound_date,
            days = format::days(days_remaining)
        );
        words.impact_label = t!("check.table_bloat.partition.impact.ends", days = format::days(days_remaining));
    } else {
        words.title =
            t!("check.table_bloat.partition.title.ended", parent = parent_short, part = last_part, date = bound_date);
        words.impact_label = t!("check.table_bloat.partition.impact.ended", date = bound_date);
    }
    words.summary =
        t!("check.table_bloat.partition.summary", parent = parent, n = parts, part = last_part, bound = bound_literal);
    words.metric_labels =
        vec![t!("check.table_bloat.partition.metric.partitions"), t!("check.table_bloat.partition.metric.days")];
    words.fix = Some(Fix {
        summary: t!("check.table_bloat.partition.fix", parent = parent, bound = bound_literal),
        sql: None,
        cost: Some(t!("check.table_bloat.partition.fix_cost")),
    });
    words.verify = vec![t!("check.table_bloat.partition.verify", parent = parent)];
    words
}
