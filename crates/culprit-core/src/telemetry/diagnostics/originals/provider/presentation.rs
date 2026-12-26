use super::{CollectionDescription, ProviderIncident, TelemetryRecord, own};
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
        let Self::Engine(incident) = self else { return None };
        let explanation = own::rules_of(&source.target.engine())?.detail(incident, source, record)?;
        Some(OriginalIncidentDetail { explanation, investigation: None })
    }
}
