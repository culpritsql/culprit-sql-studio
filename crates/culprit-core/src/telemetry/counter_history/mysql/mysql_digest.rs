//! Compare work per execution within one native digest lifetime across two adjacent windows.
use super::{CollectionDescription, DiagnosticOriginalRow, ProviderIncident, Result};
use crate::telemetry::StatementCounterEvidence as _;
use crate::telemetry::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit};
use culprit_model::{NativeQueryIdentity, ObservationBounds};
use culprit_protocol::CollectionStop;

pub use culprit_mysql_knowledge::digest_history::{MYSQL_DIGEST_SOURCE, MysqlDigestReading, MysqlDigestRegression};

use culprit_mysql_knowledge::digest_history::{DigestCounter, ROWS_EXAMINED_KEY, complete_digest_capture};
use std::collections::BTreeMap;

impl<'a> DiagnosticOriginalRow<'a> {
    pub(in crate::telemetry::counter_history) fn recorded_digest(
        &self,
        source: &CollectionDescription,
    ) -> Option<(&'a NativeQueryIdentity, MysqlDigestReading)> {
        let op = self.record.operational()?;
        let crate::ObservationBody::StatementCounters(sample) = &op.body else { return None };
        if !sample.fits_source_scope(source) || op.key != sample.key().ok()? {
            return None;
        }
        let point = MysqlDigestReading::from_original(
            &op.source,
            sample.scope,
            &sample.identity,
            &source.target.database()?.database,
            &sample.observed_at,
            self.reference,
            |counter| {
                let (key, unit) = match counter {
                    DigestCounter::Executions => (RuntimeMetricKey::Executions, RuntimeMetricUnit::Count),
                    DigestCounter::ElapsedPicoseconds => (RuntimeMetricKey::Duration, RuntimeMetricUnit::Picoseconds),
                    DigestCounter::DiskTables => (RuntimeMetricKey::TemporaryDiskTables, RuntimeMetricUnit::Count),
                    DigestCounter::RowsExamined => {
                        (RuntimeMetricKey::Native(ROWS_EXAMINED_KEY.into()), RuntimeMetricUnit::Count)
                    }
                    DigestCounter::SortMergePasses => (RuntimeMetricKey::SortMergePasses, RuntimeMetricUnit::Count),
                };
                let counter = sample.totals.iter().find(|m| m.key == key && m.unit == unit)?;
                let MeasurementValue::Integer(value) = &counter.total else { return None };
                Some(value.as_str())
            },
        )?;
        Some((&sample.identity, point))
    }
}

#[derive(Clone, Debug)]
pub struct MysqlDigestFrame {
    source: CollectionDescription,
    rows: BTreeMap<String, (NativeQueryIdentity, MysqlDigestReading)>,
}
impl MysqlDigestFrame {
    pub(in crate::telemetry::counter_history) fn from_rows(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Self> {
        let mut frame = Self { source: source.clone(), rows: BTreeMap::new() };
        let Some(header) = source.observation.snapshot() else { return Ok(frame) };
        if !complete_digest_capture(&header.sources) {
            return Ok(frame);
        }
        for row in rows {
            if let Some((identity, point)) = row.recorded_digest(source)
                && frame.rows.insert(identity.statement_counter_key()?, (identity.clone(), point)).is_some()
            {
                return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
            }
        }
        Ok(frame)
    }

    fn follows(&self, earlier: &Self) -> bool {
        self.source
            .observation
            .snapshot_acquisition_context()
            .zip(earlier.source.observation.snapshot_acquisition_context())
            .is_some_and(|(current, prior)| {
                current.matches_earlier_scope(prior)
                    && ObservationBounds::new(&prior.observed_until, &current.observed_from)
                        .is_some_and(|gap| gap.has_positive_duration())
            })
    }
    pub(in crate::telemetry::counter_history) fn regressions(
        &self,
        first: &Self,
        second: &Self,
    ) -> Vec<ProviderIncident> {
        // Journal pins and archive participants can be read in either order. Native acquisition clocks establish order.
        let (start, middle) = if second.follows(first) {
            (first, second)
        } else if first.follows(second) {
            (second, first)
        } else {
            return vec![];
        };
        if !self.follows(middle) {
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
                change.is_valid().then(|| ProviderIncident::MysqlDigestRegression { regression: Box::new(change) })
            })
            .collect()
    }
    pub(in crate::telemetry::counter_history) fn authenticates(
        &self,
        start: &Self,
        middle: &Self,
        regression: &MysqlDigestRegression,
    ) -> bool {
        let Ok(key) = regression.digest.statement_counter_key() else { return false };
        middle.follows(start)
            && self.follows(middle)
            && self.contains_after(regression)
            && start.rows.get(&key).is_some_and(|(_, point)| point == &regression.start)
            && middle.rows.get(&key).is_some_and(|(_, point)| point == &regression.middle)
    }
    pub(in crate::telemetry::counter_history) fn contains_after(&self, regression: &MysqlDigestRegression) -> bool {
        regression.is_valid()
            && regression
                .digest
                .statement_counter_key()
                .ok()
                .and_then(|k| self.rows.get(&k))
                .is_some_and(|(digest, end)| digest == &regression.digest && end == &regression.end)
    }
}
