use super::{CollectionDescription, ProviderIncident, TelemetryRecord, own};
use culprit_protocol::own_incidents::IncidentDetail;

impl ProviderIncident {
    pub fn original_detail(&self, source: &CollectionDescription, record: &TelemetryRecord) -> Option<String> {
        self.describe_original(source, record).map(|detail| detail.explanation.render())
    }

    pub fn describe_original(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<IncidentDetail> {
        if let Some(verdict) = self.original_verdict(source, record) {
            return verdict.for_incident(self);
        }
        let Self::Engine(incident) = self else { return None };
        let explanation = own::rules_of(&source.target.engine())?.detail(incident, source, record)?;
        Some(IncidentDetail { explanation, investigation: None })
    }
}
