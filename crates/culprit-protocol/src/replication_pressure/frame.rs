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

/// Optional local-member counter reading captured alongside replication gauges.
pub trait ReplicationMemberSource: ReplicationSource {
    type LocalCounters;

    /// The counters of this row, if it's about the member that the capture was read on.
    fn local_member_counters(&self, row: &DiagnosticOriginalRow<'_, Self::Record>) -> Option<Self::LocalCounters>;
}

/// A server is one member of its group. If two rows say that they are this member, none of them counts.
fn only<Found>(mut found: impl Iterator<Item = Found>) -> Option<Found> {
    let one = found.next()?;
    found.next().is_none().then_some(one)
}

#[derive(Clone, Debug)]
pub struct ReplicationHistoryFrame<Source: ReplicationMemberSource> {
    source: Source,
    readings: ReplicationReadings<Source::Gauge>,
    local_counters: Option<Source::LocalCounters>,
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
            local_counters: only(rows.iter().filter_map(|row| source.local_member_counters(row))),
            readings,
            references: rows.iter().map(|row| row.reference.clone()).collect(),
            database_writable: context.database_writable,
        }))
    }
}

impl<Source: ReplicationMemberSource> ReplicationHistoryFrame<Source> {
    pub fn local_counters(&self) -> Option<&Source::LocalCounters> {
        self.local_counters.as_ref()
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

    pub fn precedes(&self, before: &Self) -> Result<bool> {
        let selection = replication_history(&self.source, [(0, &before.source)])?;
        Ok(selection.preceding == [0])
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
        let history = replication_history(&self.source, [(0, &baseline.source), (1, &increase.source)])?;
        Ok(history.preceding == [1, 0]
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

#[cfg(test)]
#[test]
fn two_rows_about_the_same_member_count_as_none() {
    assert_eq!(only([7].into_iter()), Some(7));
    assert_eq!(only([7, 7].into_iter()), None);
    assert_eq!(only(std::iter::empty::<u8>()), None);
}
