use super::{
    CollectionDescription, PostgresDiagnosticIncident, ProviderIncident, StorageWaitObservation, TelemetryRecord,
    YsqlStorageWaitEvidence, YugabyteDiagnosticIncident,
};
use culprit_model::i18n::Message;
/// Additional operator guidance warranted by a verified original row.
pub struct OriginalIncidentDetail {
    pub explanation: Message,
    pub investigation: Option<Message>,
}
impl ProviderIncident {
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
}
