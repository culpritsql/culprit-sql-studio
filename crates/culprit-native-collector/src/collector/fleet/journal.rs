//! Native validation stays with the concrete investigation and history contracts.
use super::admission_state::{IntentIdentity, state_failed};
#[cfg(test)]
pub(super) use culprit_collector_host::fleet::journal::FocusedSettlement;
pub(super) use culprit_collector_host::fleet::journal::FocusedStage;
pub(super) use culprit_collector_host::fleet::journal::ScheduleDomain;
use culprit_collector_host::fleet::journal::ScheduleJournal;
pub use culprit_collector_host::fleet::journal::{accept_database, recorded_gaps, saved_inventory};
use culprit_core::telemetry::{DiagnosticInvestigationIntent, MAX_SOURCE_READ_STAGES};
use culprit_model::{Result, locate_error};

pub type FleetJournal = ScheduleJournal<NativeSchedule>;
pub struct NativeSchedule;
impl ScheduleDomain for NativeSchedule {
    type Intent = DiagnosticInvestigationIntent;
    type Checkpoint = super::work::Checkpoint;
    // Fixed primary stages and the closed source-observation roster including the metadata continuation.
    const MAX_FOCUSED_STAGES_PER_EPISODE: usize =
        super::investigations::MAX_PRIMARY_STAGES_PER_EPISODE + MAX_SOURCE_READ_STAGES;
    fn identity(intent: &Self::Intent) -> Result<IntentIdentity<'_>> {
        if !intent.is_valid() {
            return Err(locate_error!(state_failed()));
        }
        Ok(IntentIdentity {
            key: intent.key()?,
            episode_stage_key: intent.episode_stage_key()?,
            episode_id: &intent.episode_id,
            recipe_id: intent.qualification.recipe_id(),
            recipe_version: intent.qualification.recipe_version(),
            budget: intent.qualification.budget(),
            subject: intent.subject(),
        })
    }
}

#[cfg(test)]
mod investigations {
    use super::super::admission_state::{FocusStatus, MAX_FOCUSED_JOBS, ScheduleUpdate};
    use super::{FleetJournal, FocusedSettlement, FocusedStage, NativeSchedule, ScheduleDomain};
    use culprit_collector_host::fleet::journal::{FocusedReceipt, test_support::*};
    use rusqlite::{Connection, params};
    use std::collections::BTreeSet;
    mod tests;
}
