//! An increase requires non-overlapping, uniquely nearest original points on the selected database.
//! Whole-catalog allocation proves a quantity only. Transaction evidence also requires matching roles.
use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDateTime, Utc};
use culprit_model::{
    Counter, SourceState, StateSourceCoverage,
    time::{ObservationBounds, parse_utc_instant},
};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext};
use culprit_protocol::{
    activity::{ActivityFrameEvidence, ActivityLock, ActivityPoint, ActivitySession},
    reports::commit_pipeline::CommitPipelineIncrease,
};

use crate::operations::transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction};
use crate::storage_file_census;

mod producers;
use producers::LogIncreases;

struct Point<'a, Value> {
    capture: &'a DiagnosticCaptureRef,
    context: NativeReadContext,
    bytes: Counter,
    value: Value,
}

struct Transaction<'a> {
    reference: &'a DiagnosticEvidenceRef,
    transaction: &'a MssqlCleanupTransaction,
}

struct Allocation {
    observed_at: String,
    database_id: String,
}

pub struct LogSamples<'a> {
    primary: NativeReadContext,
    at: DateTime<Utc>,
    transactions: Vec<Point<'a, Transaction<'a>>>,
    allocations: Vec<Point<'a, Allocation>>,
}

impl<'a> LogSamples<'a> {
    pub fn new(primary: &NativeReadContext, observed_at: &str) -> Option<Self> {
        if primary.target.engine() != crate::ID || !primary.has_qualified_local_owner() {
            return None;
        }
        Some(Self {
            primary: primary.clone(),
            at: parse_utc_instant(observed_at).ok()?,
            transactions: Vec::new(),
            allocations: Vec::new(),
        })
    }

    /// The caller still owns canonical row validation and native custody.
    pub fn capture<'s>(
        &'s mut self,
        original: &'a DiagnosticCaptureRef,
        context: &'s NativeReadContext,
        read_complete: bool,
    ) -> Option<LogCapture<'s, 'a>> {
        if !read_complete || !context.same_local_database_owner(&self.primary) {
            return None;
        }
        ObservationBounds::new(&context.observed_from, &context.observed_until)?;
        Some(LogCapture { samples: self, original, context })
    }

    pub fn increases<S: ActivitySession, L: ActivityLock, Source>(
        &self,
        frame: &ActivityFrameEvidence<'_, ActivityPoint<S, L>, Source>,
    ) -> culprit_model::Result<impl Iterator<Item = CommitPipelineIncrease>> {
        let mut pending = LogIncreases::new(&self.primary);
        let mut transactions = BTreeMap::<_, Vec<_>>::new();
        for (position, row) in self.transactions.iter().enumerate() {
            let tx = row.value.transaction;
            transactions.entry((&tx.session, &tx.transaction)).or_default().push((position, row));
        }
        for points in transactions.into_values() {
            if let Some(pair) = bracket(&points, self.at, transaction_before) {
                pending.transaction(pair);
            }
        }
        let allocations = self.allocations.iter().enumerate().collect::<Vec<_>>();
        if let Some(Pair { before, after, bytes, .. }) = bracket(&allocations, self.at, allocation_before) {
            pending.allocation = Some(CommitPipelineIncrease::CatalogLogAllocationBytes {
                before: before.capture.clone(),
                after: after.capture.clone(),
                bytes,
            });
        }
        pending.observe(frame)?;
        Ok(pending.finish())
    }
}

pub struct LogCapture<'s, 'a> {
    samples: &'s mut LogSamples<'a>,
    original: &'a DiagnosticCaptureRef,
    context: &'s NativeReadContext,
}

impl<'a> LogCapture<'_, 'a> {
    pub fn has_file_census(&self, sources: &[StateSourceCoverage]) -> bool {
        sources.iter().any(|source| source.source == crate::pressure_checks::allocation::FILE_CAPACITY_SOURCE)
    }

    pub fn file_census(&mut self, read: &storage_file_census::Read<'_>) {
        if &self.context.target != read.target {
            return;
        }
        let Some(totals) = read.totals() else { return };
        let Some(bytes) = totals.log_catalog_allocated_bytes.as_deref().and_then(Counter::from_native_decimal) else {
            return;
        };
        self.samples.allocations.push(Point {
            capture: self.original,
            context: self.context.clone(),
            bytes,
            value: Allocation { observed_at: totals.observed_at, database_id: totals.database_id.into() },
        });
    }

    pub fn cleanup(
        &mut self,
        reference: &'a DiagnosticEvidenceRef,
        coverage: &StateSourceCoverage,
        horizon: &'a MssqlCleanupHorizon,
    ) {
        if self.context.database_writable.is_none()
            || self.context.database_writable != self.samples.primary.database_writable
            || coverage.state != SourceState::Collected
        {
            return;
        }
        let Some(transaction) = horizon.oldest_confirmed.as_deref() else { return };
        let Some(bytes) = transaction.log_bytes_used.as_deref().and_then(Counter::from_native_decimal) else { return };
        self.samples.transactions.push(Point {
            capture: self.original,
            context: self.context.clone(),
            bytes,
            value: Transaction { reference, transaction },
        });
    }
}

struct Pair<'a, Value> {
    before: &'a Point<'a, Value>,
    after: &'a Point<'a, Value>,
    position: usize,
    bytes: String,
}

/// Search one database and, for transactions, one native session and transaction generation.
/// Ties are ambiguous even when the quantities agree. Never use an older agreeing endpoint.
fn bracket<'a, Value>(
    points: &[(usize, &'a Point<'a, Value>)],
    at: DateTime<Utc>,
    precedes: impl Fn(&Point<'_, Value>, &Point<'_, Value>) -> bool,
) -> Option<Pair<'a, Value>> {
    let (position, after) = unique_nearest(points.iter().copied(), |(_, point)| {
        parse_utc_instant(&point.context.observed_from).ok().filter(|start| *start >= at)
    })?;
    let before = unique_nearest(points.iter().map(|(_, point)| *point), |candidate| {
        if candidate.capture == after.capture || !precedes(candidate, after) {
            return None;
        }
        parse_utc_instant(&candidate.context.observed_until).ok().filter(|end| *end <= at).map(std::cmp::Reverse)
    })?;
    let bytes = after.bytes.get().checked_sub(before.bytes.get())?;
    (bytes > 0).then(|| Pair { before, after, position, bytes: bytes.to_string() })
}

fn unique_nearest<T, K: Ord>(rows: impl Iterator<Item = T>, key: impl Fn(&T) -> Option<K>) -> Option<T> {
    let mut best: Option<(K, T)> = None;
    let mut tied = false;
    for row in rows {
        let Some(current) = key(&row) else { continue };
        match best.as_ref().map(|(key, _)| current.cmp(key)) {
            None | Some(std::cmp::Ordering::Less) => {
                best = Some((current, row));
                tied = false;
            }
            Some(std::cmp::Ordering::Equal) => tied = true,
            Some(std::cmp::Ordering::Greater) => {}
        }
    }
    if tied { None } else { best.map(|(_, row)| row) }
}

fn owner_matches(before: &NativeReadContext, after: &NativeReadContext) -> bool {
    before.same_local_database_owner(after)
        && ObservationBounds::new(&before.observed_until, &after.observed_from).is_some()
}

fn allocation_before(before: &Point<'_, Allocation>, after: &Point<'_, Allocation>) -> bool {
    owner_matches(&before.context, &after.context)
        && before.value.database_id == after.value.database_id
        && parse_utc_instant(&before.value.observed_at)
            .ok()
            .zip(parse_utc_instant(&after.value.observed_at).ok())
            .is_some_and(|(before, after)| before < after)
}

fn transaction_before(before: &Point<'_, Transaction<'_>>, after: &Point<'_, Transaction<'_>>) -> bool {
    let parse = |point: &Point<'_, Transaction<'_>>| {
        NaiveDateTime::parse_from_str(&point.value.transaction.observed_time_without_offset, "%Y-%m-%dT%H:%M:%S%.f")
            .ok()
    };
    after.context.matches_earlier_scope(&before.context)
        && parse(before).zip(parse(after)).is_some_and(|(before, after)| before < after)
}

#[cfg(test)]
mod tests;
