//! An authenticated complete replication capture can open, sustain, or positively clear a subject's incident.
use super::{CollectionDescription, DiagnosticCaptureRef, DiagnosticOriginalRow, Result, invalid};
use crate::telemetry::replication_trends::member_reading_in_capture;
use crate::telemetry::{
    ProviderIncident, ReplicationGaugeReading, ReplicationHistory, ReplicationPressurePoint,
    ReplicationPressureTrigger, ReplicationReadings, replication_scope_complete, replication_trend_context,
};
use culprit_mysql_knowledge::diagnostic_incident::MysqlDiagnosticIncident;
use culprit_mysql_knowledge::member_history::{
    ReplicationMemberCondition, ReplicationMemberInterval, ReplicationMemberReading,
};
use culprit_protocol::DiagnosticEvidenceRef;

#[derive(Clone, Debug)]
pub struct ReplicationHistoryFrame {
    source: CollectionDescription,
    readings: ReplicationReadings,
    local_counters: Option<Box<ReplicationMemberReading>>,
    references: Vec<DiagnosticEvidenceRef>,
    database_writable: Option<bool>,
}

impl ReplicationHistoryFrame {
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
            return Err(culprit_model::locate_error!(invalid()));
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
            local_counters: member_reading_in_capture(source, rows).map(Box::new),
            readings,
            references: rows.iter().map(|row| row.reference.clone()).collect(),
            database_writable: context.database_writable,
        }))
    }

    fn point(&self, reading: &ReplicationGaugeReading) -> ReplicationPressurePoint {
        ReplicationPressurePoint {
            value: culprit_model::Counter::new(reading.value),
            reference: self.references[reading.row].clone(),
        }
    }

    pub fn confirmed(&self, predecessors: &[Self]) -> Result<Vec<ReplicationPressureTrigger>> {
        self.confirmed_from(&self.preceding(predecessors)?)
    }

    pub(super) fn preceding<'a>(&self, candidates: &'a [Self]) -> Result<Vec<&'a Self>> {
        let history =
            ReplicationHistory::select(&self.source, candidates.iter().enumerate().map(|(i, p)| (i, &p.source)))?;
        Ok(history.preceding.into_iter().map(|i| &candidates[i]).collect())
    }

    fn interval_since(
        &self,
        before: &Self,
        condition: ReplicationMemberCondition,
    ) -> Option<ReplicationMemberInterval> {
        ReplicationMemberInterval::between(
            condition,
            before.local_counters.as_deref()?,
            self.local_counters.as_deref()?,
        )
    }

    pub(super) fn member_incidents(&self, before: Option<&Self>) -> Vec<ProviderIncident> {
        let Some(before) = before else { return vec![] };
        ReplicationMemberCondition::ALL
            .into_iter()
            .filter_map(|condition| self.interval_since(before, condition))
            .map(|interval| {
                ProviderIncident::Mysql(MysqlDiagnosticIncident::ReplicationMemberChange {
                    interval: Box::new(interval),
                })
            })
            .collect()
    }

    pub(in crate::telemetry) fn contains_interval(&self, interval: &ReplicationMemberInterval) -> bool {
        interval.is_valid() && self.local_counters.as_deref() == Some(&interval.after)
    }

    pub(in crate::telemetry) fn authenticates_interval(
        &self,
        before: &Self,
        interval: &ReplicationMemberInterval,
    ) -> Result<bool> {
        let selection = ReplicationHistory::select(&self.source, [(0, &before.source)])?;
        Ok(selection.preceding == [0] && self.interval_since(before, interval.condition).as_ref() == Some(interval))
    }

    pub(super) fn confirmed_from(&self, preceding: &[&Self]) -> Result<Vec<ReplicationPressureTrigger>> {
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
                trigger.is_valid().then_some(trigger).ok_or_else(|| culprit_model::locate_error!(invalid()))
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
        trigger.elevated(reading.value).then(|| &self.references[reading.row])
    }

    pub fn recovery(&self, trigger: &ReplicationPressureTrigger) -> Option<ReplicationPressurePoint> {
        let reading = self.reading(trigger)?;
        let point = self.point(reading);
        trigger.accepts_recovery(&point).then_some(point)
    }
}
