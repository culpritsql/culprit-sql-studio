//! Independent measurements in the same operational capture retain their own continuity requirements.
use super::{
    CollectionDescription, CollectionStop, CounterHistorySource, CounterIncidentInterval, DiagnosticOriginalRow,
    ProviderIncident, Result, TelemetryRecord, counter_history_predecessor,
};
use culprit_mysql_knowledge::diagnostic_incident::MysqlDiagnosticIncident;
use culprit_mysql_knowledge::{
    admission_history::{MysqlAdmissionFrame, MysqlConnectionRefusalInterval, SOURCE as GLOBAL_STATUS},
    innodb_history::InnodbHistory,
    operations::INNODB_METRICS,
};

mod mysql_digest;
pub(super) use mysql_digest::matches_after as matches_digest;

#[derive(Clone, Debug)]
pub struct MysqlOperationalFrame {
    source: CollectionDescription,
    innodb: InnodbHistory,
    admission: Option<Box<MysqlAdmissionFrame>>,
}

impl MysqlOperationalFrame {
    pub(in crate::telemetry::counter_history) fn read(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Self> {
        let snapshot = source
            .observation
            .snapshot()
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        let counters = |source: &'static str| {
            rows.iter().filter_map(move |row| {
                let set = row.record.operational()?.plain_counter_sample(source)?;
                Some((set, row.reference))
            })
        };
        Ok(Self {
            source: source.clone(),
            innodb: InnodbHistory::from_capture(snapshot, counters(INNODB_METRICS))?,
            admission: MysqlAdmissionFrame::from_capture(snapshot, counters(GLOBAL_STATUS))?.map(Box::new),
        })
    }

    pub(super) fn matches_after(
        interval: CounterIncidentInterval<'_>,
        source: &CollectionDescription,
        row: &TelemetryRecord,
    ) -> bool {
        if CounterHistorySource::for_capture(source) != Some(CounterHistorySource::MysqlOperational) {
            return false;
        }
        let Some((snapshot, row)) = source.observation.snapshot().zip(row.operational()) else {
            return false;
        };
        match interval {
            CounterIncidentInterval::Innodb(i) => {
                row.plain_counter_sample(INNODB_METRICS).is_some_and(|set| i.confirms_after(snapshot, set))
            }
            CounterIncidentInterval::ConnectionRefusals(i) => {
                row.plain_counter_sample(GLOBAL_STATUS).is_some_and(|set| i.confirms_after(snapshot, set))
            }
            CounterIncidentInterval::PurgeBacklog(i) => {
                row.plain_counter_sample(INNODB_METRICS).is_some_and(|set| i.confirms_after(snapshot, set))
            }
            _ => false,
        }
    }

    fn follows(&self, before: &Self) -> Result<bool> {
        Ok(counter_history_predecessor(&self.source, [(0, &before.source)])? == Some(0))
    }

    fn refusal_change(&self, before: &Self) -> Option<MysqlConnectionRefusalInterval> {
        self.admission.as_ref()?.change(before.admission.as_ref()?)
    }

    pub(in crate::telemetry::counter_history) fn changes_since(&self, before: &Self) -> Result<Vec<ProviderIncident>> {
        if !self.follows(before)? {
            return Ok(Vec::new());
        }
        let mut incidents: Vec<_> = self
            .innodb
            .waits()
            .changes_since(before.innodb.waits())
            .into_iter()
            .map(|interval| {
                ProviderIncident::Mysql(MysqlDiagnosticIncident::InnodbWaits { interval: Box::new(interval) })
            })
            .collect();
        if let Some(interval) = self.refusal_change(before) {
            incidents.push(ProviderIncident::Mysql(MysqlDiagnosticIncident::ConnectionRefusals {
                interval: Box::new(interval),
            }));
        }
        if let Some(crossing) = self.innodb.purge_change(&before.innodb) {
            incidents.push(ProviderIncident::Mysql(MysqlDiagnosticIncident::InnodbPurgeBacklog {
                crossing: Box::new(crossing),
            }));
        }
        Ok(incidents)
    }

    pub(in crate::telemetry::counter_history) fn authenticates(
        &self,
        before: &Self,
        interval: CounterIncidentInterval<'_>,
    ) -> Result<bool> {
        if !self.follows(before)? {
            return Ok(false);
        }
        match interval {
            CounterIncidentInterval::Innodb(i) => Ok(self.innodb.waits().authenticates(before.innodb.waits(), i)),
            CounterIncidentInterval::PurgeBacklog(i) => {
                Ok(self.innodb.purge_change(&before.innodb).as_ref() == Some(i))
            }
            CounterIncidentInterval::ConnectionRefusals(i) => Ok(self.refusal_change(before).as_ref() == Some(i)),
            _ => Ok(false),
        }
    }

    pub(in crate::telemetry::counter_history) fn contains_after(&self, interval: CounterIncidentInterval<'_>) -> bool {
        match interval {
            CounterIncidentInterval::Innodb(i) => self.innodb.waits().contains_after(i),
            CounterIncidentInterval::PurgeBacklog(i) => self.innodb.contains_purge(i),
            CounterIncidentInterval::ConnectionRefusals(i) => {
                self.admission.as_ref().is_some_and(|frame| frame.contains_after(i))
            }
            _ => false,
        }
    }
}
