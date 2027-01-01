//! The baseline and subsequent windows must belong to one qualified native acquisition series.
use std::collections::BTreeMap;

use super::reading::DigestCounter;
use super::{MYSQL_DIGEST_SOURCE, MysqlDigestReading, MysqlDigestRegression, digest_birth, reads_digests};
use culprit_model::{Counter, MeasurementScope, NativeQueryIdentity, ObservationBounds, Result, StateSourceCoverage};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeReadContext, StatementCounterSample, StatementPoint,
    counter_history::CounterEvidence,
    own_histories::{ChangedMostRows, FollowUp},
};

/// The host authenticates the original export, record key, source scope and collection header.
pub struct DigestOriginal<'a> {
    source: &'a str,
    sample: &'a StatementCounterSample,
    reference: &'a DiagnosticEvidenceRef,
}

impl<'a> DigestOriginal<'a> {
    pub fn new(point: &StatementPoint<'a>, reference: &'a DiagnosticEvidenceRef) -> Self {
        Self { source: point.source(), sample: point.sample(), reference }
    }

    fn reading(&self, context: &NativeReadContext) -> Option<MysqlDigestReading> {
        let target = context.target.database()?;
        let sample = self.sample;
        if target.engine != crate::ID
            || self.source != MYSQL_DIGEST_SOURCE
            || sample.scope != MeasurementScope::Database
            || sample.identity.qualifiers.get("schema")? != &target.database
            || !ObservationBounds::new(&context.observed_from, &context.observed_until)?
                .contains(sample.observed_at.as_str())
        {
            return None;
        }
        digest_birth(&sample.identity)?;
        let exact = |kind: DigestCounter| kind.exact(&sample.totals);
        Some(MysqlDigestReading {
            observed_at: sample.observed_at.clone(),
            reference: self.reference.clone(),
            executions: exact(DigestCounter::Executions)?,
            elapsed_picoseconds: exact(DigestCounter::ElapsedPicoseconds)?,
            disk_tables: exact(DigestCounter::DiskTables),
            rows_examined: exact(DigestCounter::RowsExamined),
            sort_merge_passes: exact(DigestCounter::SortMergePasses),
            lock_picoseconds: exact(DigestCounter::LockPicoseconds),
            cpu_picoseconds: exact(DigestCounter::CpuPicoseconds),
        })
    }
}

impl MysqlDigestRegression {
    pub fn confirms_after(&self, context: &NativeReadContext, original: &DigestOriginal<'_>) -> bool {
        original.sample.identity == self.digest && original.reading(context).as_ref() == Some(&self.end)
    }
}

#[derive(Clone, Debug)]
pub struct MysqlDigestFrame {
    context: NativeReadContext,
    rows: BTreeMap<String, Counted>,
}

#[derive(Clone, Debug)]
struct Counted {
    digest: NativeQueryIdentity,
    reading: MysqlDigestReading,
    /// `None` if the server didn't say it.
    changed_rows: Option<Counter>,
}

impl MysqlDigestFrame {
    pub const HISTORY_NAMESPACE: &'static str = "mysql-digest-cost-history-v2";
    /// Two adjacent intervals need three observations of the same digest.
    pub const HISTORY_DEPTH: u32 = 2;

    pub fn from_capture<'a>(
        context: &NativeReadContext,
        sources: &[StateSourceCoverage],
        rows: impl IntoIterator<Item = DigestOriginal<'a>>,
    ) -> Result<Self> {
        let mut frame = Self { context: context.clone(), rows: BTreeMap::new() };
        if !reads_digests(sources) {
            return Ok(frame);
        }
        for row in rows {
            let identity = &row.sample.identity;
            let Some(reading) = row.reading(context) else { continue };
            let changed_rows = DigestCounter::RowsAffected.exact(&row.sample.totals);
            let counted = Counted { digest: identity.clone(), reading, changed_rows };
            if frame.rows.insert(row.sample.key()?, counted).is_some() {
                return Err(culprit_model::locate_error!(crate::invalid()));
            }
        }
        Ok(frame)
    }

    fn follows(&self, earlier: &Self) -> bool {
        self.context.matches_earlier_scope(&earlier.context)
            && ObservationBounds::new(&earlier.context.observed_until, &self.context.observed_from)
                .is_some_and(|gap| gap.has_positive_duration())
    }

    pub fn regressions(&self, start: &Self, middle: &Self) -> Vec<MysqlDigestRegression> {
        if !middle.follows(start) || !self.follows(middle) {
            return vec![];
        }
        self.rows
            .iter()
            .filter_map(|(key, end)| {
                let change = MysqlDigestRegression {
                    digest: end.digest.clone(),
                    start: start.rows.get(key)?.reading.clone(),
                    middle: middle.rows.get(key)?.reading.clone(),
                    end: end.reading.clone(),
                };
                change.is_valid().then_some(change)
            })
            .collect()
    }
    pub fn authenticates(&self, start: &Self, middle: &Self, regression: &MysqlDigestRegression) -> bool {
        let Ok(key) = regression.digest.statement_counter_key() else { return false };
        middle.follows(start)
            && self.follows(middle)
            && self.contains_after(regression)
            && start.rows.get(&key).is_some_and(|counted| counted.reading == regression.start)
            && middle.rows.get(&key).is_some_and(|counted| counted.reading == regression.middle)
    }
    /// What this read and the one before it say about a statement that got slower. The server can have started its count
    /// again since then, but not between these two reads.
    pub fn follow_up<'a>(&'a self, before: &'a Self, regression: &MysqlDigestRegression) -> Option<FollowUp<'a>> {
        if !self.follows(before) {
            return None;
        }
        let is_same = |digest: &NativeQueryIdentity| {
            digest.query_id == regression.digest.query_id
                && digest.qualifiers.get("schema").map(String::as_str) == regression.schema()
        };
        let (key, Counted { reading: now, .. }) = self.rows.iter().find(|(_, counted)| is_same(&counted.digest))?;
        let before = &before.rows.get(key)?.reading;
        let is_over = regression.is_over(before, now)?;
        Some(FollowUp { evidence: CounterEvidence::pair(&before.reference, &now.reference), is_over })
    }

    pub fn contains_after(&self, regression: &MysqlDigestRegression) -> bool {
        regression.is_valid()
            && regression
                .digest
                .statement_counter_key()
                .ok()
                .and_then(|k| self.rows.get(&k))
                .is_some_and(|end| end.digest == regression.digest && end.reading == regression.end)
    }

    /// `server` is the ID that the counters of a server keep.
    pub fn is_read_on(&self, server: &str) -> bool {
        self.context.partition.member().and_then(|member| member.telemetry_id().ok()).as_deref() == Some(server)
    }

    /// Who changed the most rows in a time that these reads enclose. `before` has the oldest first. The reads of other
    /// counters come at other moments, so two that follow each other seldom enclose the time between two of those.
    pub fn changed_most_rows<'a>(
        &'a self,
        before: &[&'a Self],
        during: ObservationBounds,
    ) -> Option<ChangedMostRows<'a>> {
        let mut later = self;
        for &earlier in before.iter().rev() {
            if !later.follows(earlier) {
                return None;
            }
            let between = ObservationBounds::new(&earlier.context.observed_until, &self.context.observed_from)?;
            if between.start() <= during.start() && during.end() <= between.end() {
                return self.most_rows_since(earlier, between);
            }
            later = earlier;
        }
        None
    }

    fn most_rows_since<'a>(&'a self, earlier: &'a Self, during: ObservationBounds) -> Option<ChangedMostRows<'a>> {
        let (mut most, mut of_all): (Option<ChangedMostRows<'a>>, u64) = (None, 0);
        for (key, now) in &self.rows {
            // Nobody can say who changed the most if one of them doesn't say what it changed.
            let total = now.changed_rows?.get();
            let before = earlier.rows.get(key);
            let rows = match before {
                Some(before) => total.checked_sub(before.changed_rows?.get())?,
                None => total,
            };
            of_all = of_all.checked_add(rows)?;
            // One that the earlier read didn't list can have changed all of these rows before it. It counts for the others,
            // but nobody can name it.
            let began = || i64::try_from(digest_birth(&now.digest)?).ok();
            let is_known = before.is_some() || began().is_some_and(|at| at > during.start().timestamp_micros());
            if is_known && most.as_ref().is_none_or(|most| rows > most.rows) {
                let before = &before.or_else(|| earlier.rows.values().next())?.reading.reference;
                let after = &now.reading.reference;
                most = Some(ChangedMostRows { statement: &now.digest, rows, of_all: 0, before, after, during });
            }
        }
        most.map(|most| ChangedMostRows { of_all, ..most }).filter(|most| most.rows > of_all / 2)
    }
}

#[cfg(test)]
mod tests;
