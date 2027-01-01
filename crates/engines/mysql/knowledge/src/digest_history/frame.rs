//! The baseline and subsequent windows must belong to one qualified native acquisition series.
use std::collections::BTreeMap;

use super::reading::DigestCounter;
use super::{MYSQL_DIGEST_SOURCE, MysqlDigestReading, MysqlDigestRegression, digest_birth, reads_digests};
use culprit_model::{MeasurementScope, NativeQueryIdentity, ObservationBounds, Result, StateSourceCoverage};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeReadContext, StatementCounterSample, StatementPoint, counter_history::CounterEvidence,
    own_histories::FollowUp,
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
    rows: BTreeMap<String, (NativeQueryIdentity, MysqlDigestReading)>,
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
            if let Some(point) = row.reading(context)
                && frame.rows.insert(row.sample.key()?, (identity.clone(), point)).is_some()
            {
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
            .filter_map(|(key, (digest, end))| {
                let (_, start) = start.rows.get(key)?;
                let (_, middle) = middle.rows.get(key)?;
                let change = MysqlDigestRegression {
                    digest: digest.clone(),
                    start: start.clone(),
                    middle: middle.clone(),
                    end: end.clone(),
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
            && start.rows.get(&key).is_some_and(|(_, point)| point == &regression.start)
            && middle.rows.get(&key).is_some_and(|(_, point)| point == &regression.middle)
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
        let (key, (_, now)) = self.rows.iter().find(|(_, (digest, _))| is_same(digest))?;
        let (_, before) = before.rows.get(key)?;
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
                .is_some_and(|(digest, end)| digest == &regression.digest && end == &regression.end)
    }
}
