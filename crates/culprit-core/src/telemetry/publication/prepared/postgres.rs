use crate::facts::PostgresFact;
use crate::telemetry::publication::worker_contexts;
use culprit_model::Result;

pub(crate) fn prepare_publication(fact: &PostgresFact, input: &mut super::PreparedNative) -> Result<()> {
    if let PostgresFact::ReadableSecondaryRecovery(point) = fact {
        worker_contexts::project_recovery(input, point)?;
    }
    Ok(())
}
