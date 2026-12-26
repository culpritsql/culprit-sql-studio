//! An authenticated complete replication capture can open, sustain, or positively clear a subject's incident.
use super::{
    ReplicationGaugeReading, ReplicationMeasurement, ReplicationPressurePoint, ReplicationPressureTrigger,
    ReplicationReadings, ReplicationSource, qualified_context, replication_history,
};
use crate::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticOriginalRow, DiagnosticOriginals,
    RetainedRecord,
};
use culprit_model::{Counter, Result};

/// What a capture says about a replication group besides its gauges.
pub trait ReplicationMemberSource: ReplicationSource {
    type MemberReadings;

    /// What these rows say about the member that the capture was read on, and about the others of its group.
    fn member_readings(&self, rows: &[DiagnosticOriginalRow<'_, Self::Record>]) -> Option<Self::MemberReadings>;
}

#[derive(Clone, Debug)]
pub struct ReplicationHistoryFrame<Source: ReplicationMemberSource> {
    source: Source,
    readings: ReplicationReadings<Source::Gauge>,
    member_readings: Option<Source::MemberReadings>,
    references: Vec<DiagnosticEvidenceRef>,
    database_writable: Option<bool>,
}

impl<Source> ReplicationHistoryFrame<Source>
where
    Source: ReplicationMemberSource + Clone,
    Source::Record: RetainedRecord<Source = Source>,
{
    pub fn from_rows(
        source: &Source,
        parent: &DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'_, Source::Record>],
    ) -> Result<Option<Self>> {
        if qualified_context(source).is_none() {
            return Ok(None);
        }
        Self::from_verified(&DiagnosticOriginals::new(source, parent, rows)?)
    }

    pub fn from_verified(originals: &DiagnosticOriginals<'_, Source::Record>) -> Result<Option<Self>> {
        let source = originals.source();
        let rows = originals.rows();
        let Some(context) = qualified_context(source) else {
            return Ok(None);
        };
        let readings = ReplicationReadings::from_records(source, rows.iter().map(|row| row.record))?;
        Ok(Some(Self {
            source: source.clone(),
            member_readings: source.member_readings(rows),
            readings,
            references: rows.iter().map(|row| row.reference.clone()).collect(),
            database_writable: context.database_writable,
        }))
    }
}

impl<Source: ReplicationMemberSource> ReplicationHistoryFrame<Source> {
    pub fn member_readings(&self) -> Option<&Source::MemberReadings> {
        self.member_readings.as_ref()
    }

    fn point(&self, reading: &ReplicationGaugeReading) -> ReplicationPressurePoint {
        ReplicationPressurePoint { value: Counter::new(reading.value), reference: self.references[reading.row].clone() }
    }

    pub fn confirmed(&self, predecessors: &[Self]) -> Result<Vec<ReplicationPressureTrigger<Source::Gauge>>> {
        self.confirmed_from(&self.preceding(predecessors)?)
    }

    pub fn preceding<'a>(&self, candidates: &'a [Self]) -> Result<Vec<&'a Self>> {
        let history = replication_history(&self.source, candidates.iter().enumerate().map(|(i, p)| (i, &p.source)))?;
        Ok(history.preceding.into_iter().map(|i| &candidates[i]).collect())
    }

    /// Whether these are the captures right before this one, the oldest first.
    pub fn directly_follows(&self, before: &[&Self]) -> Result<bool> {
        let history = replication_history(&self.source, before.iter().enumerate().map(|(i, one)| (i, &one.source)))?;
        Ok(history.preceding.iter().copied().eq((0..before.len()).rev()))
    }

    pub fn confirmed_from(&self, preceding: &[&Self]) -> Result<Vec<ReplicationPressureTrigger<Source::Gauge>>> {
        let [increase, baseline] = preceding else {
            return Ok(vec![]);
        };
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
                trigger
                    .is_valid()
                    .then_some(trigger)
                    .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
            })
            .collect()
    }

    /// The caller has checked that both are about the same server. A restart in between changes nothing about the lag.
    fn reading(&self, trigger: &ReplicationPressureTrigger<Source::Gauge>) -> Option<&ReplicationGaugeReading>
    where
        Source::Gauge: ReplicationMeasurement + Ord,
    {
        let reading = self.readings.for_subject(trigger.gauge, &trigger.binding)?;
        (self.database_writable == trigger.database_writable && reading.subject == trigger.subject).then_some(reading)
    }

    pub fn authenticates_opening(
        &self,
        baseline: &Self,
        increase: &Self,
        trigger: &ReplicationPressureTrigger<Source::Gauge>,
    ) -> Result<bool> {
        Ok(self.directly_follows(&[baseline, increase])?
            && trigger.is_valid()
            && [baseline, increase, self]
                .into_iter()
                .zip(trigger.points())
                .all(|(frame, point)| frame.reading(trigger).is_some_and(|reading| frame.point(reading) == *point)))
    }

    pub fn persisting(&self, trigger: &ReplicationPressureTrigger<Source::Gauge>) -> Option<&DiagnosticEvidenceRef> {
        let reading = self.reading(trigger)?;
        trigger.elevated(reading.value).then(|| &self.references[reading.row])
    }

    pub fn recovery(&self, trigger: &ReplicationPressureTrigger<Source::Gauge>) -> Option<ReplicationPressurePoint> {
        let reading = self.reading(trigger)?;
        let point = self.point(reading);
        trigger.accepts_recovery(&point).then_some(point)
    }
}
