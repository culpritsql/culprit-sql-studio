//! A read of the counters answers for the interval since the read before it. It has the totals of both for each listed
//! statement, and the sum of the others.
//! Exact definition identity includes every recorded qualifier and reset epoch.
use crate::family::statement_history::{earlier_reading, removed_since};
use crate::paged_capture::STATEMENTS;
use crate::statements::{guarded_sample_owner, is_top_level};
use culprit_check_kit::counter_growth::CounterGrowth;
use culprit_model::{
    MeasurementScope, NativeQueryIdentity, ObservationBounds, Result, UtcInstant,
    error_detail::DeliveryProblem,
    locate_error,
    plan::DefinitionPayload,
    workload::{
        QueryStat, StatementOrigin, StatementWorkBaseline,
        family::{RecordedInterval, WorkExtent},
        share::RecognizedStatements,
    },
};
use culprit_protocol::{
    NativeReadContext, StatementCapture, StatementCounterRow, StatementCounterSample, StatementPopulation,
    StatementQueryMetrics, UnlistedStatements, query_definitions::QueryDefinition,
};
use std::collections::BTreeMap;

pub(super) type EntryKey = (String, BTreeMap<String, String>);

pub(super) fn entry_key(identity: &NativeQueryIdentity) -> EntryKey {
    (identity.query_id.clone(), identity.qualifiers.clone())
}

#[derive(Clone, Copy)]
pub struct Definition<'a> {
    pub position: usize,
    pub identity: &'a NativeQueryIdentity,
    pub origin: StatementOrigin,
    pub sql: &'a DefinitionPayload,
    pub context: &'a BTreeMap<String, String>,
}

#[derive(Default)]
pub struct Definitions<'a> {
    pub(super) entries: BTreeMap<EntryKey, Definition<'a>>,
}

impl<'a> Definitions<'a> {
    pub fn from_entries(entries: impl IntoIterator<Item = &'a QueryDefinition>) -> Result<Self> {
        let mut definitions = Self::default();
        for (position, entry) in entries.into_iter().enumerate() {
            definitions.record(Definition {
                position,
                identity: &entry.identity,
                origin: entry.origin,
                sql: &entry.sql,
                context: &entry.context,
            })?;
        }
        Ok(definitions)
    }

    pub(super) fn record(&mut self, definition: Definition<'a>) -> Result<()> {
        let std::collections::btree_map::Entry::Vacant(slot) = self.entries.entry(entry_key(definition.identity))
        else {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        };
        slot.insert(definition);
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct CounterPoint<'a> {
    pub(super) context: &'a NativeReadContext,
    pub(super) rows: &'a [StatementCounterRow<'a>],
    all: Option<&'a StatementPopulation>,
}

/// The work of one statement in an interval.
pub(super) struct Work {
    /// The place of its counters in the read.
    pub(super) position: usize,
    /// The statement with the counters of the interval alone.
    pub(super) sample: StatementCounterSample,
    pub(super) extent: WorkExtent,
}

/// What ran between a read and the one before it.
pub struct Interval<'a> {
    pub(super) from: &'a UtcInstant,
    pub(super) until: &'a UtcInstant,
    pub(super) hours: f64,
    /// At least this much if the server can have lost a part of it, or if the read couldn't look at every statement.
    pub(super) extent: WorkExtent,
    /// Without the ones for which nobody knows which part of their totals is new.
    pub(super) statements: BTreeMap<EntryKey, Work>,
    pub(super) unlisted: &'a UnlistedStatements,
    pub(super) nested: &'a UnlistedStatements,
}

const MAX_COST_COMPARISON_HOURS: f64 = 1.0;

#[derive(Default)]
pub struct Intervals<'a> {
    pub(super) current: Option<Interval<'a>>,
    pub(super) previous: Option<Interval<'a>>,
}

impl<'a> CounterPoint<'a> {
    /// The caller validates the source receipt and complete coverage before offering its rows.
    pub fn guarded(capture: StatementCapture<'a>) -> Option<Self> {
        let StatementCapture { source, context, rows, all } = capture;
        let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until)?;
        if source != STATEMENTS
            || context.target.engine() != crate::ID
            || context.target.database().is_none()
            || !context.has_qualified_local_owner()
            || context.database_writable.is_none()
            || all.is_some_and(|all| {
                all.scope != MeasurementScope::Database || !bounds.contains(all.observed_at.as_str())
            })
        {
            return None;
        }
        let mut owner = None;
        for row in rows {
            let identity = guarded_sample_owner(row.sample).ok()?;
            if !bounds.contains(row.sample.observed_at.as_str()) || owner.is_some_and(|current| current != identity) {
                return None;
            }
            owner = Some(identity);
        }
        Some(Self { context, rows, all })
    }

    /// `preceding` is the capture before this one. It only serves to compare the costs of two short intervals that meet.
    pub fn project<'definition>(
        self,
        entries: impl IntoIterator<Item = &'definition QueryDefinition>,
        preceding: Option<CounterPoint<'_>>,
        scoped_id: impl Fn(&NativeQueryIdentity) -> Result<String>,
        rank: impl Fn(RecordedInterval<'_>) -> Option<RecognizedStatements>,
    ) -> Result<super::Population> {
        let definitions = Definitions::from_entries(entries)?;
        super::projection::project_population(self, &definitions, &self.intervals(preceding), scoped_id, rank)
    }

    pub(super) fn intervals<'both>(self, preceding: Option<CounterPoint<'both>>) -> Intervals<'both>
    where
        'a: 'both,
    {
        let Some(current) = self.interval() else { return Intervals::default() };
        let previous = preceding
            .filter(|before| self.context.matches_earlier_scope(before.context))
            .and_then(CounterPoint::interval)
            .filter(|before| {
                before.until == current.from && before.hours.max(current.hours) <= MAX_COST_COMPARISON_HOURS
            });
        Intervals { current: Some(current), previous }
    }

    /// None if the read isn't compared with an earlier one. Then its counters are the ones since the last reset.
    pub(super) fn interval(self) -> Option<Interval<'a>> {
        let all = self.all?;
        let since = all.since.as_ref()?;
        let elapsed = ObservationBounds::new(since.observed_at.as_str(), all.observed_at.as_str())?.duration()?;
        let removed = removed_since(since.removals, all.removals);
        let known = self.rows.len() as u64
            + u64::from(since.unchanged)
            + u64::from(since.unlisted.statements)
            + u64::from(since.nested.statements);
        // The work of a statement that the server removed is lost with it.
        let complete = !removed && known >= u64::from(all.statements);
        let mut extent = since.unlisted.extent.max(if complete { WorkExtent::Exact } else { WorkExtent::AtLeast });
        let mut statements = BTreeMap::new();
        for row in self.rows {
            let growth = earlier_reading(row.earlier?, row.sample, removed).growth(&row.sample.totals);
            let own_extent = growth.as_ref().map_or(WorkExtent::AtLeast, |growth| growth.extent);
            if is_top_level(&row.sample.identity) {
                extent = extent.max(own_extent);
            }
            let Some(CounterGrowth { continues, totals, .. }) = growth else { continue };
            // The shortest and the longest run can be from before, unless the server counts the statement only since then.
            let distributions = if continues { vec![] } else { row.sample.distributions.clone() };
            let sample = StatementCounterSample { totals, distributions, ..row.sample.clone() };
            statements
                .insert(entry_key(&row.sample.identity), Work { position: row.position, sample, extent: own_extent });
        }
        Some(Interval {
            from: &since.observed_at,
            until: &all.observed_at,
            hours: elapsed.as_secs_f64() / 3600.0,
            extent,
            statements,
            unlisted: &since.unlisted,
            nested: &since.nested,
        })
    }
}

impl Interval<'_> {
    pub(super) fn attach_baseline(&self, key: &EntryKey, query: &mut QueryStat) -> Result<Option<usize>> {
        let Some(Work { position, sample: prior, .. }) = self.statements.get(key) else { return Ok(None) };
        let Some(metrics) = StatementQueryMetrics::from_sample(prior)? else { return Ok(None) };
        let temporary_work = prior.temporary_work(STATEMENTS)?.into_iter().next();
        let parallel_workers = crate::statements::parallel_workers(&prior.totals);
        if temporary_work.is_none() && parallel_workers.is_none() {
            return Ok(None);
        }
        query.costs.get_or_insert_with(Default::default).preceding_work = Some(Box::new(StatementWorkBaseline {
            from: self.from.as_str().to_owned(),
            until: self.until.as_str().to_owned(),
            executions: metrics.executions,
            mean_time_ms: metrics.mean_time_ms,
            temporary_work,
            parallel_workers,
        }));
        Ok(Some(*position))
    }
}
