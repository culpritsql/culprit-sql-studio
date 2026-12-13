use super::{
    CollectionDescription, PostgresDiagnosticIncident, ProviderIncident, ReplicationIncident, StorageWaitObservation,
    TelemetryRecord, YsqlStorageWaitEvidence, YugabyteDiagnosticIncident,
};
use culprit_model::{i18n::Message, message};
use culprit_mysql_knowledge::incidents as mysql_incidents;
use culprit_protocol::{DiagnosticLifecycle, replication_pressure::ReplicationMeasurement};
/// Additional operator guidance warranted by a verified original row.
pub struct OriginalIncidentDetail {
    pub explanation: Message,
    pub investigation: Option<Message>,
}
impl ProviderIncident {
    pub fn recorded_details(&self) -> Vec<Message> {
        match self {
            Self::Mysql(incident) => incident.recorded_details(),
            Self::Postgres(incident) => incident.recorded_details(),
            _ => Vec::new(),
        }
    }

    pub fn original_detail(&self, source: &CollectionDescription, record: &TelemetryRecord) -> Option<String> {
        self.describe_original(source, record).map(|detail| detail.explanation.render())
    }

    pub fn describe_original(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<OriginalIncidentDetail> {
        if let Some(verdict) = self.original_verdict(source, record) {
            return verdict.for_incident(self);
        }
        let TelemetryRecord::Operational(row) = record else { return None };
        let explanation = match self {
            Self::Yugabyte(YugabyteDiagnosticIncident::YsqlStorageWait { request }) => {
                let evidence = YsqlStorageWaitEvidence::from_original(source, row)?;
                (&evidence.request == request.as_ref()).then(|| evidence.explanation())
            }
            Self::Postgres(PostgresDiagnosticIncident::TimescaleMaterializationLate { view, max_lag_minutes }) => {
                let point = source.timescale_original()?.freshness(row)?;
                if &point.view != view
                    || point.objective()?.max_lag_minutes != *max_lag_minutes
                    || !point.behind_objective()?
                {
                    return None;
                }
                point.freshness_description()
            }
            _ => None,
        }?;
        Some(OriginalIncidentDetail { explanation, investigation: None })
    }

    pub fn title(&self) -> Message {
        match self {
            Self::Replication { problem } => problem.title(),
            Self::ReplicationPressure { trigger } => {
                trigger.gauge.change(&trigger.subject, trigger.baseline.value.get(), trigger.confirmation.value.get())
            }
            Self::Postgres(incident) => incident.title(),
            Self::Mysql(incident) => incident.title(),
            Self::Yugabyte(incident) => incident.title(),
            Self::Mssql(incident) => incident.title(),
        }
    }
    pub fn next_step(&self, lifecycle: DiagnosticLifecycle) -> Message {
        if lifecycle == DiagnosticLifecycle::Resolved { self.verification() } else { self.guidance() }
    }
    pub fn guidance(&self) -> Message {
        match self {
            Self::Replication { problem } => problem.guidance(),
            Self::ReplicationPressure { trigger } => trigger.gauge.verification(),
            Self::Postgres(incident) => incident.guidance(),
            Self::Mysql(incident) => incident.guidance(),
            Self::Yugabyte(incident) => incident.guidance(),
            Self::Mssql(incident) => incident.guidance(),
        }
    }
    pub fn verification(&self) -> Message {
        match self {
            Self::ReplicationPressure { trigger } => trigger.gauge.verification(),
            Self::Replication { problem: ReplicationIncident::ChannelStopped { .. } } => {
                mysql_incidents::channel_failure_verification()
            }
            Self::Replication { problem: ReplicationIncident::MovementSuspended { .. } } => {
                message!("incident.native.ag.verify")
            }
            Self::Replication { problem: ReplicationIncident::SlotLost { .. } } => {
                message!("incident.native.slot.verify")
            }
            Self::Postgres(incident) => incident.verification(),
            Self::Mysql(incident) => incident.verification(),
            Self::Yugabyte(incident) => incident.verification(),
            Self::Mssql(incident) => incident.verification(),
        }
    }
}
