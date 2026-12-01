use super::*;
use culprit_core::facts::PostgresFact;
pub(super) fn prepare(input: &mut Value, fact: &PostgresFact) -> Result<()> {
    if let PostgresFact::ReadableSecondaryRecovery(point) = fact {
        project_postgres_recovery(input, point)?;
    }
    Ok(())
}

fn project_postgres_recovery(input: &mut Value, point: &PostgresReadableSecondaryRecoveryPoint) -> Result<()> {
    if !point.is_valid() {
        return Err(invalid());
    }
    crate::analytical::worker_contexts::project_request(
        input,
        "/record/data/body/data/fact/data",
        SourceReadQuestion::ReadableSecondaryRecovery,
        &point.context,
        &point.focus,
    )
}
