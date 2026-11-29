//! Independent measurements in the same operational capture retain their own continuity requirements.
use super::{innodb::InnodbWaitReadings, mysql_admission::MysqlAdmissionFrame, *};

#[derive(Clone, Debug)]
pub struct MysqlOperationalFrame {
    innodb: InnodbWaitReadings,
    admission: Option<Box<MysqlAdmissionFrame>>,
}

impl MysqlOperationalFrame {
    pub(super) fn read(source: &CollectionDescription, rows: &[DiagnosticOriginalRow<'_>]) -> Result<Self> {
        Ok(Self {
            innodb: InnodbWaitReadings::from_verified(source, rows)?,
            admission: MysqlAdmissionFrame::read(source, rows)?.map(Box::new),
        })
    }

    fn refusal_change(&self, before: &Self) -> Option<MysqlConnectionRefusalInterval> {
        self.admission.as_ref()?.change(before.admission.as_ref()?)
    }

    pub(super) fn changes_since(&self, before: &Self) -> Result<Vec<ProviderIncident>> {
        let mut incidents: Vec<_> = self
            .innodb
            .changes_since(&before.innodb)?
            .into_iter()
            .map(|interval| ProviderIncident::InnodbWaits { interval: Box::new(interval) })
            .collect();
        if let Some(interval) = self.refusal_change(before) {
            incidents.push(ProviderIncident::ConnectionRefusals { interval: Box::new(interval) });
        }
        Ok(incidents)
    }

    pub(super) fn authenticates(&self, before: &Self, interval: CounterIncidentInterval<'_>) -> Result<bool> {
        match interval {
            CounterIncidentInterval::Innodb(i) => self.innodb.authenticates(&before.innodb, i),
            CounterIncidentInterval::ConnectionRefusals(i) => Ok(self.refusal_change(before).as_ref() == Some(i)),
            CounterIncidentInterval::Postgres(_) => Ok(false),
        }
    }

    pub(super) fn contains_after(&self, interval: CounterIncidentInterval<'_>) -> bool {
        match interval {
            CounterIncidentInterval::Innodb(i) => self.innodb.contains_after(i),
            CounterIncidentInterval::ConnectionRefusals(i) => {
                self.admission.as_ref().is_some_and(|frame| frame.contains_after(i))
            }
            CounterIncidentInterval::Postgres(_) => false,
        }
    }
}
