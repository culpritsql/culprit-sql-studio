//! An authenticated complete replication capture can open, sustain, or positively clear a subject's incident.
use super::*;

#[derive(Clone, Debug)]
pub struct ReplicationPressureFrame {
    source: CollectionDescription,
    readings: ReplicationReadings,
    references: Vec<DiagnosticEvidenceRef>,
    database_writable: Option<bool>,
}

impl ReplicationPressureFrame {
    pub fn from_rows(
        source: &CollectionDescription,
        parent: &DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<Self>> {
        if replication_trend_context(source).is_none() || !replication_scope_complete(source) {
            return Ok(None);
        }
        if source.captured_range()?.scope_id != parent.source_scope_id
            || !source.observation.snapshot().is_some_and(|header| header.records as usize == rows.len())
        {
            return Err(invalid());
        }
        for row in rows {
            row.verify(source, parent)?;
        }
        Self::from_verified(source, rows)
    }

    pub(super) fn from_verified(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<Self>> {
        let Some(context) = replication_trend_context(source).filter(|_| replication_scope_complete(source)) else {
            return Ok(None);
        };
        let readings = ReplicationReadings::from_records(source, rows.iter().map(|row| row.record))?;
        Ok(Some(Self {
            source: source.clone(),
            readings,
            references: rows.iter().map(|row| row.reference.clone()).collect(),
            database_writable: context.database_writable,
        }))
    }

    fn point(&self, reading: &ReplicationGaugeReading) -> ReplicationPressurePoint {
        ReplicationPressurePoint { value: reading.value.to_string(), reference: self.references[reading.row].clone() }
    }

    pub fn confirmed(&self, predecessors: &[Self]) -> Result<Vec<ReplicationPressureTrigger>> {
        let selection =
            ReplicationHistory::select(&self.source, predecessors.iter().enumerate().map(|(i, p)| (i, &p.source)))?;
        let [increase, baseline] = selection.preceding.as_slice() else { return Ok(vec![]) };
        let (increase, baseline) = (&predecessors[*increase], &predecessors[*baseline]);
        self.readings
            .confirmed(&baseline.readings, &increase.readings)
            .map(|change| {
                let trigger = ReplicationPressureTrigger {
                    gauge: change.key.gauge,
                    binding: change.key.binding.clone(),
                    subject: change.current.subject.clone(),
                    database_writable: self.database_writable,
                    baseline: baseline.point(change.baseline),
                    increase: increase.point(change.increase),
                    confirmation: self.point(change.current),
                };
                trigger.is_valid().then_some(trigger).ok_or_else(invalid)
            })
            .collect()
    }

    fn reading(&self, trigger: &ReplicationPressureTrigger) -> Option<&ReplicationGaugeReading> {
        let reading = self.readings.for_subject(trigger.gauge, &trigger.binding)?;
        (self.database_writable == trigger.database_writable
            && reading.subject == trigger.subject
            && self.references[reading.row].source_scope_id == trigger.confirmation.reference.source_scope_id)
            .then_some(reading)
    }

    pub fn authenticates_opening(
        &self,
        baseline: &Self,
        increase: &Self,
        trigger: &ReplicationPressureTrigger,
    ) -> Result<bool> {
        let history = ReplicationHistory::select(&self.source, [(0, &baseline.source), (1, &increase.source)])?;
        Ok(history.preceding == [1, 0]
            && trigger.is_valid()
            && [baseline, increase, self]
                .into_iter()
                .zip(trigger.points())
                .all(|(frame, point)| frame.reading(trigger).is_some_and(|reading| frame.point(reading) == *point)))
    }

    pub fn persisting(&self, trigger: &ReplicationPressureTrigger) -> Option<&DiagnosticEvidenceRef> {
        let reading = self.reading(trigger)?;
        trigger
            .gauge
            .observed_growth(trigger.baseline.value.parse().ok()?, reading.value)
            .then(|| &self.references[reading.row])
    }

    pub fn recovery(&self, trigger: &ReplicationPressureTrigger) -> Option<&DiagnosticEvidenceRef> {
        let reading = self.reading(trigger)?;
        (reading.value <= trigger.baseline.value.parse::<u64>().ok()?).then(|| &self.references[reading.row])
    }
}
