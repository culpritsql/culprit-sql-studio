//! Native validation stays with the concrete investigation and history contracts.
use super::{
    admission_state::{IntentIdentity, state_failed},
    journal::{ScheduleDomain, ScheduleJournal},
};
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
            recipe_id: &intent.recipe_id,
            recipe_version: intent.recipe_version,
            budget: &intent.budget,
            subject: intent.subject(),
        })
    }
}
