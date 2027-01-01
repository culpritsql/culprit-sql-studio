//! What a saved read of the statement counters says about the time since the read before it.
use super::{CountedStatements, a_sum_fell, earlier_reading, removed_since};
use crate::counter_growth::CounterGrowth;
use culprit_model::{NativeQueryIdentity, ObservationBounds, UtcInstant, workload::family::WorkExtent};
use culprit_protocol::{StatementCounterRow, StatementCounterSample, StatementPopulation, UnlistedStatements};
use std::collections::BTreeMap;

/// The ID of a statement with everything that belongs to it.
pub type EntryKey = (String, BTreeMap<String, String>);

pub fn entry_key(identity: &NativeQueryIdentity) -> EntryKey {
    (identity.query_id.clone(), identity.qualifiers.clone())
}

/// The work of one statement in an interval.
pub struct ChangedStatement {
    /// The place of its counters in the read.
    pub position: usize,
    /// The statement with the counters of the interval alone.
    pub sample: StatementCounterSample,
    pub extent: WorkExtent,
}

/// What ran between a read and the one before it.
pub struct StatementInterval<'a> {
    pub from: &'a UtcInstant,
    pub until: &'a UtcInstant,
    pub hours: f64,
    /// At least this much if the server can have lost a part of it, or if the read couldn't look at every statement.
    pub extent: WorkExtent,
    /// How often the server removed statements in between, if it did and says so.
    pub removals: Option<u64>,
    /// Without the ones for which nobody knows which part of their totals is new.
    pub statements: BTreeMap<EntryKey, ChangedStatement>,
    pub unlisted: &'a UnlistedStatements,
    pub nested: &'a UnlistedStatements,
}

impl<'a> StatementInterval<'a> {
    /// None if the read isn't compared with an earlier one. Then its counters are the ones since the last reset.
    pub fn of<Engine: CountedStatements>(
        rows: &[StatementCounterRow<'_>],
        all: &'a StatementPopulation,
    ) -> Option<Self> {
        let since = all.since.as_ref()?;
        let elapsed = ObservationBounds::new(since.observed_at.as_str(), all.observed_at.as_str())?.duration()?;
        let removed = removed_since(since.removals, all.removals) || a_sum_fell(&since.totals, &all.totals);
        let known = rows.len() as u64
            + u64::from(since.unchanged)
            + u64::from(since.unlisted.statements)
            + u64::from(since.nested.statements);
        // The work of a statement that the server removed is lost with it.
        let complete = !removed && known >= u64::from(all.statements);
        let mut extent = since.unlisted.extent.max(if complete { WorkExtent::Exact } else { WorkExtent::AtLeast });
        let mut statements = BTreeMap::new();
        for row in rows {
            let growth = earlier_reading(row.earlier?, row.sample, removed).growth(&row.sample.totals);
            let own_extent = growth.as_ref().map_or(WorkExtent::AtLeast, |growth| growth.extent);
            if !Engine::is_nested(&row.sample.identity) {
                extent = extent.max(own_extent);
            }
            let Some(CounterGrowth { continues, totals, .. }) = growth else { continue };
            // The shortest and the longest run can be from before, unless the server counts the statement only since then.
            let distributions = if continues { vec![] } else { row.sample.distributions.clone() };
            let sample = StatementCounterSample { totals, distributions, ..row.sample.clone() };
            let changed = ChangedStatement { position: row.position, sample, extent: own_extent };
            statements.insert(entry_key(&row.sample.identity), changed);
        }
        Some(Self {
            from: &since.observed_at,
            until: &all.observed_at,
            hours: elapsed.as_secs_f64() / 3600.0,
            extent,
            removals: since.removals.zip(all.removals).and_then(|(before, now)| now.get().checked_sub(before.get())),
            statements,
            unlisted: &since.unlisted,
            nested: &since.nested,
        })
    }
}
