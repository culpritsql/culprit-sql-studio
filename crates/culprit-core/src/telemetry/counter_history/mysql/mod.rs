//! Independent measurements in the same operational capture retain their own continuity requirements.
use super::*;
use culprit_mysql_knowledge::innodb_waits::InnodbWaitReadings;

mod mysql_admission;
mod mysql_digest;

pub use mysql_admission::{MysqlConnectionRefusalInterval, MysqlStatusReading};
pub(in crate::telemetry) use mysql_digest::MYSQL_DIGEST_CAPTURE;
pub(in crate::telemetry::counter_history) use mysql_digest::is_capture as is_mysql_digest_capture;
pub(super) use mysql_digest::matches_after as matches_digest_after;
pub use mysql_digest::{MYSQL_DIGEST_SOURCE, MysqlDigestFrame, MysqlDigestReading, MysqlDigestRegression};

use culprit_mysql_knowledge::admission_history::MysqlAdmissionFrame;
pub(super) use mysql_admission::matches_after as matches_admission_after;

#[derive(Clone, Debug)]
pub struct MysqlOperationalFrame {
    source: CollectionDescription,
    innodb: InnodbWaitReadings,
    purge: Option<Box<InnodbPurgeReading>>,
    admission: Option<Box<MysqlAdmissionFrame>>,
}

impl MysqlOperationalFrame {
    pub(in crate::telemetry::counter_history) fn read(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Self> {
        Ok(Self {
            source: source.clone(),
            innodb: innodb::from_verified(source, rows)?,
            purge: innodb_purge::in_capture(source, rows)?.map(Box::new),
            admission: mysql_admission::read_admission_frame(source, rows)?.map(Box::new),
        })
    }

    fn follows(&self, before: &Self) -> Result<bool> {
        Ok(counter_history_predecessor(&self.source, [(0, &before.source)])? == Some(0))
    }

    fn purge_change(&self, before: &Self) -> Option<InnodbPurgeBacklog> {
        InnodbPurgeBacklog::between(before.purge.as_deref()?, self.purge.as_deref()?)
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
            .changes_since(&before.innodb)
            .into_iter()
            .map(|interval| ProviderIncident::InnodbWaits { interval: Box::new(interval) })
            .collect();
        if let Some(interval) = self.refusal_change(before) {
            incidents.push(ProviderIncident::ConnectionRefusals { interval: Box::new(interval) });
        }
        if let Some(crossing) = self.purge_change(before) {
            incidents.push(ProviderIncident::InnodbPurgeBacklog { crossing: Box::new(crossing) });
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
            CounterIncidentInterval::Innodb(i) => Ok(self.innodb.authenticates(&before.innodb, i)),
            CounterIncidentInterval::PurgeBacklog(i) => Ok(self.purge_change(before).as_ref() == Some(i)),
            CounterIncidentInterval::ConnectionRefusals(i) => Ok(self.refusal_change(before).as_ref() == Some(i)),
            _ => Ok(false),
        }
    }

    pub(in crate::telemetry::counter_history) fn contains_after(&self, interval: CounterIncidentInterval<'_>) -> bool {
        match interval {
            CounterIncidentInterval::Innodb(i) => self.innodb.contains_after(i),
            CounterIncidentInterval::PurgeBacklog(i) => self.purge.as_deref() == Some(&i.after) && i.exceeded_limit(),
            CounterIncidentInterval::ConnectionRefusals(i) => {
                self.admission.as_ref().is_some_and(|frame| frame.contains_after(i))
            }
            _ => false,
        }
    }
}
