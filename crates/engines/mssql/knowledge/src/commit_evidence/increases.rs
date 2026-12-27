//! An increase requires non-overlapping, uniquely nearest original points on the selected database.
//! Whole-catalog allocation proves a quantity only. Transaction evidence also requires matching roles.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use culprit_check_kit::own_commits::{LogSizeRead, LogSizes};
use culprit_model::{
    Counter, Result, SourceState,
    time::{ObservationBounds, parse_utc_instant},
};
use culprit_protocol::{
    DatasetFields, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext,
    activity::{ActivityFrameEvidence, ActivityLock, ActivityPoint, ActivitySession},
    own_rows::{HostRow, Lends},
    reports::commit_pipeline::CommitPipelineIncrease,
};

use crate::{
    dataset::MssqlDataset,
    facts::{MssqlFact, snapshot::FactIn},
    operations::{reads::cleanup::CleanupFamily, transactions::MssqlCleanupTransaction},
    pressure_checks::allocation::{CAPACITY_SOURCES, FILE_CAPACITY_SOURCE},
    resources::space::read::StorageRead,
};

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

/// Open transactions say how much log they wrote, and the catalog of the files how big the log is. An embedder can name the
/// source of the transactions as it likes.
pub(crate) const SIZES: &[LogSizes<MssqlDataset>] = &[
    LogSizes { dataset: DatasetFields::Cleanup, only: None },
    LogSizes { dataset: DatasetFields::Operational, only: Some(&CAPACITY_SOURCES) },
];

pub(crate) fn growth<Row: HostRow + 'static, Session: ActivitySession, Lock: ActivityLock, Source>(
    frame: &ActivityFrameEvidence<'_, ActivityPoint<Session, Lock>, Source>,
    sizes: &[LogSizeRead<'_, FactIn<Row>>],
) -> Result<Vec<CommitPipelineIncrease>> {
    let Some(mut samples) = LogSamples::new(frame.context(), &frame.native().at) else { return Ok(Vec::new()) };
    for size in sizes {
        samples.observe(size)?;
    }
    Ok(samples.increases(frame)?.collect())
}

struct LogSamples<'a> {
    primary: NativeReadContext,
    at: DateTime<Utc>,
    transactions: Vec<Point<'a, Transaction<'a>>>,
    allocations: Vec<Point<'a, Allocation>>,
}

impl<'a> LogSamples<'a> {
    fn new(primary: &NativeReadContext, observed_at: &str) -> Option<Self> {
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

    /// A part of a capture, or one of another database, says nothing about this log.
    fn observe<Row: HostRow>(&mut self, size: &'a LogSizeRead<'_, FactIn<Row>>) -> Result<()> {
        let LogSizeRead { read, context, .. } = size;
        if read.records == 0
            || !read.is_complete()
            || !context.same_local_database_owner(&self.primary)
            || ObservationBounds::new(&context.observed_from, &context.observed_until).is_none()
        {
            return Ok(());
        }
        for row in &read.rows {
            if let Some(MssqlFact::MssqlCleanupHorizon(horizon)) = row.lend()
                && let Some(transaction) = horizon.oldest_confirmed.as_deref()
                && CleanupFamily::Horizon.accepts_source(row.sample.source.as_str())
            {
                let measured = read.sources.iter().any(|source| {
                    source.source == row.sample.source.as_str() && source.state == SourceState::Collected
                });
                if measured {
                    self.transaction(size, size.receipt(row)?, transaction);
                }
            }
        }
        if read.sources.iter().any(|source| source.source == FILE_CAPACITY_SOURCE) {
            self.files(size, &StorageRead::from_source(read, &read.rows, true)?);
        }
        Ok(())
    }

    fn transaction<Row: HostRow>(
        &mut self,
        size: &'a LogSizeRead<'_, FactIn<Row>>,
        reference: &'a DiagnosticEvidenceRef,
        transaction: &'a MssqlCleanupTransaction,
    ) {
        let writable = size.context.database_writable;
        let Some(bytes) = transaction.log_bytes_used else { return };
        if writable.is_some() && writable == self.primary.database_writable {
            let value = Transaction { reference, transaction };
            self.transactions.push(Point { capture: size.read.capture, context: size.context.clone(), bytes, value });
        }
    }

    fn files<Row: HostRow>(&mut self, size: &'a LogSizeRead<'_, FactIn<Row>>, storage: &StorageRead) {
        let census = storage.file_census().filter(|census| *census.target == size.context.target);
        let Some(totals) = census.and_then(|census| census.totals()) else { return };
        let Some(bytes) = totals.log_catalog_allocated_bytes else { return };
        let value = Allocation { observed_at: totals.observed_at, database_id: totals.database_id.into() };
        self.allocations.push(Point { capture: size.read.capture, context: size.context.clone(), bytes, value });
    }

    fn increases<S: ActivitySession, L: ActivityLock, Source>(
        &self,
        frame: &ActivityFrameEvidence<'_, ActivityPoint<S, L>, Source>,
    ) -> Result<impl Iterator<Item = CommitPipelineIncrease>> {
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
        culprit_model::time::parse_local_time(&point.value.transaction.observed_time_without_offset)
    };
    after.context.matches_earlier_scope(&before.context)
        && parse(before).zip(parse(after)).is_some_and(|(before, after)| before < after)
}

#[cfg(test)]
mod tests;
