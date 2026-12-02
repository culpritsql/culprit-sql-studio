//! Native membership and read coverage bind the three original digest points.
use super::*;
use std::collections::BTreeMap;

pub(super) fn read<'a>(
    source: &CollectionDescription,
    row: &DiagnosticOriginalRow<'a>,
) -> Option<(&'a NativeQueryIdentity, MysqlDigestReading)> {
    let TelemetryRecord::Operational(op) = row.record else { return None };
    let crate::ObservationBody::StatementCounters(sample) = &op.body else { return None };
    let schema = &source.target.database()?.database;
    if op.source != MYSQL_DIGEST_SOURCE
        || sample.scope != crate::MeasurementScope::Database
        || !sample.fits_source_scope(source)
        || sample.identity.qualifiers.get("schema") != Some(schema)
        || op.key != sample.key().ok()?
        || digest_birth(&sample.identity).is_none()
    {
        return None;
    }
    let counter = |key, unit| {
        let counter = sample.totals.iter().find(|m| m.key == key && m.unit == unit)?;
        let MeasurementValue::Integer(value) = &counter.total else { return None };
        exact_counter(value).then(|| value.clone())
    };
    Some((
        &sample.identity,
        MysqlDigestReading {
            observed_at: sample.observed_at.clone(),
            reference: row.reference.clone(),
            executions: counter(RuntimeMetricKey::Executions, RuntimeMetricUnit::Count)?,
            elapsed_picoseconds: counter(RuntimeMetricKey::Duration, RuntimeMetricUnit::Picoseconds)?,
            disk_tables: counter(RuntimeMetricKey::TemporaryDiskTables, RuntimeMetricUnit::Count),
            rows_examined: counter(RuntimeMetricKey::Native("mysql.rows-examined".into()), RuntimeMetricUnit::Count),
            sort_merge_passes: counter(RuntimeMetricKey::SortMergePasses, RuntimeMetricUnit::Count),
        },
    ))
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
        if !matches!(header.sources.as_slice(), [coverage] if coverage.source == MYSQL_DIGEST_SOURCE
            && coverage.complete_scope && coverage.error_code.is_none() && coverage.stopped.is_none())
        {
            return Ok(frame);
        }
        for row in rows {
            if let Some((identity, point)) = read(source, row)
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
