use crate::telemetry::{
    CollectionDescription, DiagnosticSourceKind, ProviderIncidentSource, counter_history_predecessor,
    diagnostic_original_source_kind,
};
use culprit_model::error::Result;
use culprit_postgres_knowledge::incident_history::PostgresIncidentFamily;
/// The header is a discovery key. The authenticated row must still establish the physical owner and statistics reset.
pub fn postgres_error_history_source(source: &CollectionDescription) -> bool {
    matches!(
        diagnostic_original_source_kind(source),
        Some(DiagnosticSourceKind::Provider(ProviderIncidentSource::Postgres(PostgresIncidentFamily::Database)))
    )
}

pub fn postgres_error_predecessor<'a>(
    current: &CollectionDescription,
    candidates: impl IntoIterator<Item = (usize, &'a CollectionDescription)>,
) -> Result<Option<usize>> {
    if !postgres_error_history_source(current) {
        return Ok(None);
    }
    counter_history_predecessor(current, candidates)
}
