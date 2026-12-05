use super::*;
use crate::facts::PostgresFact;
use culprit_model::locate_error;
impl PostgresFact {
    pub(crate) fn prepare_publication(&self, input: &mut Value) -> Result<()> {
        if let PostgresFact::ReadableSecondaryRecovery(point) = self {
            project_postgres_recovery(input, point)?;
        }
        Ok(())
    }
}

fn project_postgres_recovery(input: &mut Value, point: &PostgresReadableSecondaryRecoveryPoint) -> Result<()> {
    if !point.is_valid() {
        return Err(locate_error!(invalid(), "evidence.postgres_preparation.secondary_recovery"));
    }
    crate::telemetry::publication::worker_contexts::project_request(
        input,
        "/record/data/body/data/fact/data",
        SourceReadQuestion::ReadableSecondaryRecovery,
        &point.context,
        &point.focus,
    )
}
