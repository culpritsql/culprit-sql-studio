//! SQL Server index counters describe an individual metadata-cache lifetime on one native member.
//! Table escalation increases require the same complete index population at both observations.

use std::collections::BTreeMap;

use culprit_check_kit::own_history::CountedSince;
use culprit_model::{catalog::IndexStat, format::epoch_seconds, identity::ScanReference};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod events;
#[cfg(test)]
mod tests;

use super::{
    IndexContention, IndexEscalationCounts, IndexLockCounts, index_reset_at_or_before, same_index_counter_generation,
    valid_counter_delta,
};

/// Per-index lock counters from an earlier scan. Missing indexes, a restart or counters that shrink do not establish
/// zero activity. A provider without per-index lock counters supplies no baseline.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct ContentionBaseline {
    pub taken_at: String,
    pub indexes: BTreeMap<String, IndexLockCounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub reference: Option<ScanReference>,
}

/// The lock escalations an earlier scan counted, separately from timed lock waits.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct EscalationBaseline {
    /// When the earlier scan was taken (UTC, ISO 8601).
    pub taken_at: String,
    /// Per-index points grouped by the exact serialized (schema, table) pair. Every index in the table must keep
    /// the same native owner, counter generation and membership before its table delta can be established.
    pub tables: BTreeMap<String, BTreeMap<String, IndexEscalationCounts>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub reference: Option<ScanReference>,
}

type EscalationPoints = BTreeMap<String, IndexEscalationCounts>;

/// Current native counters indexed once, including how many observations need proof for full-window zeroes.
pub struct IndexPopulation<'a> {
    rows: Vec<(&'a IndexStat, &'a IndexContention)>,
    reference: ScanReference,
    measured_indexes: usize,
    measured_tables: usize,
    locks: BTreeMap<String, IndexLockCounts>,
    tables: BTreeMap<String, EscalationPoints>,
}

fn index_key(schema: &str, table: &str, name: &str) -> String {
    serde_json::to_string(&(schema, table, name)).expect("three index name strings")
}

fn table_key(schema: &str, table: &str) -> String {
    serde_json::to_string(&(schema, table)).expect("two table name strings")
}

#[derive(Default)]
struct TableCounters<'a> {
    rows: BTreeMap<&'a str, Option<&'a IndexContention>>,
    duplicate: bool,
    measured: usize,
}

impl<'a> TableCounters<'a> {
    fn record(&mut self, index: &'a IndexStat, counters: Option<&'a IndexContention>) {
        self.measured += usize::from(counters.is_some());
        self.duplicate |= self.rows.insert(index.name.as_str(), counters).is_some();
    }
}

impl IndexContention {
    fn lock_point(&self) -> Option<IndexLockCounts> {
        self.valid_lock_counts().then(|| IndexLockCounts {
            source_owner: self.source_owner.clone(),
            reset: self.reset.clone(),
            waits: self.lock_waits(),
            wait_ms: self.lock_wait_ms(),
        })
    }

    fn escalation_point(&self) -> Option<IndexEscalationCounts> {
        let source_owner = self.source_owner.as_ref()?;
        valid_counter_delta(0.0, self.lock_escalations).then(|| IndexEscalationCounts {
            source_owner: source_owner.clone(),
            reset: self.reset.clone(),
            count: self.lock_escalations,
        })
    }
}

impl<'a> IndexPopulation<'a> {
    pub(crate) fn observed(&self) -> impl Iterator<Item = (&'a IndexStat, &'a IndexContention)> + '_ {
        self.rows.iter().copied()
    }

    pub(crate) fn taken_at(&self) -> &str {
        &self.reference.taken_at
    }

    pub fn from_scan(
        reference: ScanReference,
        rows: impl Iterator<Item = (&'a IndexStat, Option<&'a IndexContention>)>,
    ) -> Self {
        let mut population = Self {
            rows: Vec::new(),
            reference,
            measured_indexes: 0,
            measured_tables: 0,
            locks: BTreeMap::new(),
            tables: BTreeMap::new(),
        };
        if population.reference.database.as_ref().is_some_and(|db| db.engine != crate::ID) {
            return population;
        }

        let mut groups = BTreeMap::<_, TableCounters>::new();
        for (index, counters) in rows {
            if let Some(point) = counters {
                population.rows.push((index, point));
            }
            groups.entry((&index.schema, &index.table)).or_default().record(index, counters);
        }
        let unique = groups.values().all(|points| !points.duplicate);
        if !unique {
            population.rows.retain(|(index, _)| !groups[&(&index.schema, &index.table)].duplicate);
        }
        for ((schema, table), rows) in groups {
            population.include_table(schema, table, rows, unique);
        }
        population
    }

    fn include_table(&mut self, schema: &str, table: &str, rows: TableCounters<'_>, unique: bool) {
        if rows.measured == 0 {
            return;
        }
        self.measured_tables += 1;
        self.measured_indexes += rows.measured;
        if rows.duplicate {
            return;
        }
        let count = rows.rows.len();
        let mut points = EscalationPoints::new();
        for (name, counters) in rows.rows {
            let Some(counters) = counters.filter(|row| row.has_counter_owner(&self.reference.taken_at)) else {
                continue;
            };
            if unique && let Some(point) = counters.lock_point() {
                self.locks.insert(index_key(schema, table, name), point);
            }
            if let Some(point) = counters.escalation_point()
                && points.values().next().is_none_or(|first| first.source_owner == point.source_owner)
            {
                points.insert(name.to_owned(), point);
            }
        }
        if points.len() == count {
            self.tables.insert(table_key(schema, table), points);
        }
    }

    fn accepts(&self, reference: Option<&ScanReference>, taken_at: &str) -> Option<()> {
        let prior = reference?;
        (prior.taken_at == taken_at
            && epoch_seconds(taken_at)? <= epoch_seconds(&self.reference.taken_at)?
            && prior.database.as_ref()?.comparison(self.reference.database.as_ref()?).allows_comparison())
        .then_some(())
    }

    /// The lock counters that an earlier scan and this one can compare, with what was counted since. Never a counter whose
    /// lifetime changed.
    fn comparable_locks<'p>(
        &'p self,
        earlier: &'p IndexPopulation<'_>,
    ) -> impl Iterator<Item = (&'p String, &'p IndexLockCounts, IndexLockCounts)> {
        let taken_at = &earlier.reference.taken_at;
        let locks = self.accepts(Some(&earlier.reference), taken_at).map(|()| &earlier.locks);
        locks
            .into_iter()
            .flatten()
            .filter_map(move |(key, then)| Some((key, then, self.lock_delta(key, then, taken_at)?)))
    }

    /// The tables whose escalations both can compare. Every index of such a table is in both scans, so it's never a part of
    /// a total.
    fn comparable_escalations<'p>(
        &'p self,
        earlier: &'p IndexPopulation<'_>,
    ) -> impl Iterator<Item = (&'p String, &'p EscalationPoints, f64)> {
        let taken_at = &earlier.reference.taken_at;
        let tables = self.accepts(Some(&earlier.reference), taken_at).map(|()| &earlier.tables);
        tables
            .into_iter()
            .flatten()
            .filter_map(move |(key, then)| Some((key, then, self.escalation_delta(key, then, taken_at)?)))
    }

    pub fn locks_since(&self, earlier: &IndexPopulation<'_>) -> CountedSince {
        let grew = self.comparable_locks(earlier).map(|(_, _, since)| since.waits > 0.0 || since.wait_ms > 0.0);
        CountedSince::of(grew, self.measured_indexes)
    }

    pub fn escalations_since(&self, earlier: &IndexPopulation<'_>) -> CountedSince {
        let grew = self.comparable_escalations(earlier).map(|(_, _, since)| since > 0.0);
        CountedSince::of(grew, self.measured_tables)
    }

    /// What this scan's lock counters start from. `None` if the earlier scan has nothing to compare them with.
    pub fn locks_from(&self, earlier: &IndexPopulation<'_>) -> Option<ContentionBaseline> {
        let indexes: BTreeMap<_, _> =
            self.comparable_locks(earlier).map(|(key, then, _)| (key.clone(), then.clone())).collect();
        (!indexes.is_empty()).then(|| ContentionBaseline {
            taken_at: earlier.reference.taken_at.clone(),
            indexes,
            reference: Some(earlier.reference.clone()),
        })
    }

    pub fn escalations_from(&self, earlier: &IndexPopulation<'_>) -> Option<EscalationBaseline> {
        let tables: BTreeMap<_, _> =
            self.comparable_escalations(earlier).map(|(key, then, _)| (key.clone(), then.clone())).collect();
        (!tables.is_empty()).then(|| EscalationBaseline {
            taken_at: earlier.reference.taken_at.clone(),
            tables,
            reference: Some(earlier.reference.clone()),
        })
    }

    fn lock_delta(&self, key: &str, then: &IndexLockCounts, at: &str) -> Option<IndexLockCounts> {
        let now = self.locks.get(key)?;
        (index_reset_at_or_before(&then.reset, at)
            && same_index_counter_generation(
                then.source_owner.as_ref(),
                &then.reset,
                now.source_owner.as_ref(),
                &now.reset,
            )
            && valid_counter_delta(then.waits, now.waits)
            && valid_counter_delta(then.wait_ms, now.wait_ms))
        .then(|| IndexLockCounts {
            source_owner: now.source_owner.clone(),
            reset: now.reset.clone(),
            waits: now.waits - then.waits,
            wait_ms: now.wait_ms - then.wait_ms,
        })
    }

    fn escalation_delta(&self, key: &str, before: &EscalationPoints, at: &str) -> Option<f64> {
        let after = self.tables.get(key)?;
        if before.is_empty() || before.len() != after.len() {
            return None;
        }
        let mut total = 0.0;
        for (index, then) in before {
            let now = after.get(index)?;
            if !index_reset_at_or_before(&then.reset, at)
                || !same_index_counter_generation(
                    Some(&then.source_owner),
                    &then.reset,
                    Some(&now.source_owner),
                    &now.reset,
                )
                || !valid_counter_delta(then.count, now.count)
            {
                return None;
            }
            total += now.count - then.count;
        }
        total.is_finite().then_some(total)
    }
}

impl ContentionBaseline {
    /// A stored baseline must prove its origin even when the current index name and member match.
    pub fn since(&self, current: &IndexPopulation<'_>, index: &IndexStat) -> Option<IndexLockCounts> {
        current.accepts(self.reference.as_ref(), &self.taken_at)?;
        let key = index_key(&index.schema, &index.table, &index.name);
        current.lock_delta(&key, self.indexes.get(&key)?, &self.taken_at)
    }
}

impl EscalationBaseline {
    pub fn since(&self, current: &IndexPopulation<'_>, schema: &str, table: &str) -> Option<f64> {
        current.accepts(self.reference.as_ref(), &self.taken_at)?;
        let key = table_key(schema, table);
        current.escalation_delta(&key, self.tables.get(&key)?, &self.taken_at)
    }
}

/// Compared lock-wait and lock-escalation baselines between two SQL Server index populations.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IndexBaselines {
    pub contention: Option<ContentionBaseline>,
    pub escalations: Option<EscalationBaseline>,
    pub unchanged_locks: bool,
    pub unchanged_escalations: bool,
}

impl IndexBaselines {
    pub fn from_populations(later: &IndexPopulation<'_>, earlier: &IndexPopulation<'_>) -> Self {
        Self {
            contention: later.locks_from(earlier),
            escalations: later.escalations_from(earlier),
            unchanged_locks: later.locks_since(earlier).unchanged,
            unchanged_escalations: later.escalations_since(earlier).unchanged,
        }
    }
}
