use super::{PostgresReadableSecondaryRecoveryPoint, Result, SourceReadQuestion, invalid};
use crate::facts::PostgresFact;
use culprit_model::locate_error;
pub(crate) fn prepare_publication(fact: &PostgresFact, input: &mut super::PreparedNative) -> Result<()> {
    if let PostgresFact::ReadableSecondaryRecovery(point) = fact {
        project_postgres_recovery(input, point)?;
    }
    Ok(())
}

fn project_postgres_recovery(
    input: &mut super::PreparedNative,
    point: &PostgresReadableSecondaryRecoveryPoint,
) -> Result<()> {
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
