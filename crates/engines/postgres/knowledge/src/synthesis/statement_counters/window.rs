//! Only complete, owner-qualified counter rosters can establish an interval.
//! Exact definition identity includes every recorded qualifier and reset epoch.
use super::{difference_sample, non_zero_executions};
use crate::statements::{StatementOwner, guarded_sample_owner, is_top_level};
use culprit_model::{
    NativeQueryIdentity, ObservationBounds, Result,
    error_detail::DeliveryProblem,
    locate_error, parse_utc_instant,
    plan::DefinitionPayload,
    time::canonical_time,
    workload::{QueryStat, StatementOrigin, StatementWorkBaseline},
};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeReadContext, StatementCounterRow, StatementCounterSample, StatementQueryMetrics,
    query_definitions::QueryDefinition,
};
use std::collections::BTreeMap;

pub(super) const SOURCE: &str = "pg_stat_statements";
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
    owner: Option<StatementOwner<'a>>,
    pub(super) context: &'a NativeReadContext,
    pub(super) rows: &'a [StatementCounterRow<'a>],
}

pub struct DeltaWindow {
    start_point: NativeReadContext,
    pub(super) end_point: NativeReadContext,
    pub(super) from: String,
    pub(super) until: String,
    pub(super) hours: f64,
    pub(super) samples: BTreeMap<EntryKey, (StatementCounterSample, Option<DiagnosticEvidenceRef>)>,
}

const MAX_COST_COMPARISON_HOURS: f64 = 1.0;

#[derive(Default)]
pub struct StatementWindows {
    pub(super) current: Option<DeltaWindow>,
    pub(super) previous: Option<DeltaWindow>,
}

impl StatementWindows {
    /// Compare immediately adjacent costs only when both intervals are short enough.
    pub fn from_current(current: DeltaWindow, preceding: impl FnOnce() -> Result<Option<DeltaWindow>>) -> Result<Self> {
        let previous = if current.hours <= MAX_COST_COMPARISON_HOURS {
            preceding()?
                .filter(|window| window.end_point == current.start_point && window.hours <= MAX_COST_COMPARISON_HOURS)
        } else {
            None
        };
        Ok(Self { current: Some(current), previous })
    }
}

impl<'a> CounterPoint<'a> {
    /// The caller validates the source receipt and complete coverage before offering its rows.
    pub fn guarded(context: &'a NativeReadContext, rows: &'a [StatementCounterRow<'a>]) -> Option<Self> {
        let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until)?;
        if context.target.engine() != crate::ID
            || context.target.database().is_none()
            || !context.has_qualified_local_owner()
            || context.database_writable.is_none()
        {
            return None;
        }
        let mut owner = None;
        for row in rows {
            let identity = guarded_sample_owner(row.sample).ok()?;
            if !bounds.contains(&row.sample.observed_at) || owner.is_some_and(|current| current != identity) {
                return None;
            }
            owner = Some(identity);
        }
        Some(Self { owner, context, rows })
    }

    pub fn interval_until(
        self,
        later: CounterPoint<'_>,
        definitions: &Definitions<'_>,
        reference: impl Fn(usize) -> Result<DiagnosticEvidenceRef>,
    ) -> Result<Option<DeltaWindow>> {
        let earlier_ctx = self.context;
        let primary_ctx = later.context;
        let primary_rows = later.rows;
        if !primary_ctx.matches_earlier_scope(earlier_ctx)
            || self.owner.zip(later.owner).is_some_and(|(earlier, current)| earlier != current)
        {
            return Ok(None);
        }
        let Some(elapsed) = ObservationBounds::new(&earlier_ctx.observed_from, &primary_ctx.observed_until)
            .and_then(|bounds| bounds.duration())
            .filter(|duration| !duration.is_zero())
        else {
            return Ok(None);
        };
        let hours = elapsed.as_secs_f64() / 3600.0;
        let mut earlier_top = BTreeMap::new();
        for row in self.rows {
            if is_top_level(&row.sample.identity) {
                earlier_top.insert(entry_key(&row.sample.identity), (row.position, row.sample));
            }
        }
        let primary_top: BTreeMap<EntryKey, &StatementCounterSample> = primary_rows
            .iter()
            .filter(|row| is_top_level(&row.sample.identity))
            .map(|row| (entry_key(&row.sample.identity), row.sample))
            .collect();

        // Every non-excluded top-level entry from the earlier point must survive with its identical reset marker;
        // otherwise eviction or reset lost an unknown share of the interval denominator.
        for (id, (_, sample)) in &earlier_top {
            let excluded = definitions.entries.get(id).is_some_and(|def| def.origin.excludes_application_work());
            if excluded {
                continue;
            }
            if !primary_top.contains_key(id) && non_zero_executions(sample) {
                return Ok(None);
            }
        }
        let earlier_from = parse_utc_instant(&earlier_ctx.observed_from)?;
        let mut samples = BTreeMap::new();
        for row in primary_rows.iter().filter(|row| is_top_level(&row.sample.identity)) {
            let key = entry_key(&row.sample.identity);
            if let Some(&(earlier_pos, before)) = earlier_top.get(&key) {
                let Some(differenced) = difference_sample(before, row.sample) else {
                    return Ok(None);
                };
                samples.insert(key, (differenced, Some(reference(earlier_pos)?)));
            } else {
                let Some(since) = row.sample.identity.qualifiers.get("stats_since") else { return Ok(None) };
                if parse_utc_instant(since)? < earlier_from {
                    return Ok(None);
                }
                samples.insert(key, (row.sample.clone(), None));
            }
        }
        Ok(Some(DeltaWindow {
            start_point: earlier_ctx.clone(),
            end_point: primary_ctx.clone(),
            from: canonical_time(&earlier_ctx.observed_from)?,
            until: canonical_time(&primary_ctx.observed_until)?,
            hours,
            samples,
        }))
    }
}

impl DeltaWindow {
    pub(super) fn attach_baseline(
        &self,
        key: &EntryKey,
        query: &mut QueryStat,
    ) -> Result<Option<DiagnosticEvidenceRef>> {
        let Some((prior, Some(reference))) = self.samples.get(key) else { return Ok(None) };
        let Some(metrics) = StatementQueryMetrics::from_sample(prior)? else { return Ok(None) };
        let temporary_work = prior.temporary_work(SOURCE)?.into_iter().next();
        let parallel_workers = crate::statements::parallel_workers(&prior.totals);
        if temporary_work.is_none() && parallel_workers.is_none() {
            return Ok(None);
        }
        query.costs.get_or_insert_with(Default::default).preceding_work = Some(Box::new(StatementWorkBaseline {
            from: self.from.clone(),
            until: self.until.clone(),
            executions: metrics.executions,
            mean_time_ms: metrics.mean_time_ms,
            temporary_work,
            parallel_workers,
        }));
        Ok(Some(reference.clone()))
    }
}
