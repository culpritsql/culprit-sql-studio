//! What the incidents of one database may take in the saved state, in one step and in one row.
use super::*;
use culprit_model::{
    error_detail::{DeliveryProblem, OutboxProblem},
    serialization::json_size,
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, MAX_DIAGNOSTIC_EPISODES, collector_diagnostics::forget_oldest,
};

// A revision retains the raw roster both as report references and as its immutable input inventory.
const DIAGNOSTIC_PAGE_BYTES: u32 = 512 * 1024;

pub(super) fn local_budget() -> CollectionBudget {
    CollectionBudget {
        page_rows: 128,
        max_snapshot_rows: (MAX_DIAGNOSTIC_EPISODES * 2) as u32,
        page_bytes: DIAGNOSTIC_PAGE_BYTES,
        total_bytes: stored::MAX_DIAGNOSIS_BYTES as u32,
        max_pages: 128,
        max_queries: 1,
        ..Default::default()
    }
}

fn diagnostic_request(
    input: &DiagnosticInput,
    update: &DiagnosticUpdate,
    target: &CollectionTarget,
) -> Result<CollectionRequest> {
    let subject = match target {
        CollectionTarget::Database(_) => CollectionSubject::Database,
        CollectionTarget::ConfiguredConnection(_) => {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
        }
        CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
    };
    Ok(CollectionRequest {
        subject,
        selection: CollectionSelection::Diagnostics {
            parent: input.parent.clone(),
            controller_version: input.controller_version,
            step_id: update.step_id.clone(),
        },
        budget: local_budget(),
    })
}

pub(super) fn make_room(update: &mut DiagnosticUpdate) -> bool {
    let mut has_forgotten = false;
    while json_size(&update.checkpoint, MAX_CHECKPOINT_BYTES).is_err() && forget_oldest(&mut update.checkpoint.episodes)
    {
        has_forgotten = true;
    }
    has_forgotten
}

/// Room for what the file adds to each row. The encoder still admits every final row.
const ENVELOPE_ALLOWANCE_BYTES: usize = 2048;

/// What the diagnosis needs beside its evidence. It reads nothing, so an error is about the diagnosis alone.
pub(super) fn sized(
    input: &DiagnosticInput,
    update: &DiagnosticUpdate,
) -> std::result::Result<(CollectionRequest, Vec<DiagnosticCheckpointPart>), Unfit> {
    if json_size(update, stored::MAX_UPDATE_BYTES).is_err()
        || json_size(&update.checkpoint, MAX_CHECKPOINT_BYTES).is_err()
    {
        return Err(Unfit::Diagnosis(locate_error!(DeliveryProblem::Capacity.error(), "diagnostic.commit.size")));
    }
    let request = input.controller_target().and_then(|target| diagnostic_request(input, update, target));
    let request = request.map_err(Unfit::Diagnosis)?;
    let page = (request.budget.page_bytes as usize).saturating_sub(ENVELOPE_ALLOWANCE_BYTES);
    let too_large = update.revisions.iter().filter(|revision| json_size(revision, page).is_err());
    let because = || locate_error!(DeliveryProblem::Capacity.error(), "diagnostic.commit.revision_size");
    if let Some(too_large) = unfit_steps(too_large, because) {
        return Err(too_large);
    }
    let parts = checkpoint_parts(&update.checkpoint, &request.budget).map_err(Unfit::Diagnosis)?;
    Ok((request, parts))
}

pub(super) fn checkpoint_parts(
    checkpoint: &DiagnosticCheckpoint,
    budget: &CollectionBudget,
) -> Result<Vec<DiagnosticCheckpointPart>> {
    let mut output = Vec::new();
    let mut part = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: checkpoint.controller_version,
        target: checkpoint.target.clone(),
        input: checkpoint.input.clone(),
        part: 0,
        parts: MAX_DIAGNOSTIC_EPISODES as u32,
        watch: checkpoint.watch.clone(),
        ended: checkpoint.ended.clone(),
        recorded: checkpoint.recorded.clone(),
        episodes: vec![],
    };
    let limit =
        (budget.page_bytes as usize).checked_sub(ENVELOPE_ALLOWANCE_BYTES).ok_or_else(|| locate_error!(integrity()))?;
    for episode in &checkpoint.episodes {
        part.episodes.push(episode.clone());
        if serde_json::to_vec(&part).map_err(|_| locate_error!(integrity()))?.len() > limit {
            let last = part.episodes.pop().ok_or_else(|| locate_error!(integrity()))?;
            if part.episodes.is_empty() {
                return Err(locate_error!(problem(OutboxProblem::Capacity)));
            }
            output.push(part);
            part = DiagnosticCheckpointPart {
                id: String::new(),
                controller_version: checkpoint.controller_version,
                target: checkpoint.target.clone(),
                input: checkpoint.input.clone(),
                part: output.len() as u32,
                parts: MAX_DIAGNOSTIC_EPISODES as u32,
                watch: checkpoint.watch.clone(),
                ended: checkpoint.ended.clone(),
                recorded: checkpoint.recorded.clone(),
                episodes: vec![last],
            };
            if serde_json::to_vec(&part).map_err(|_| locate_error!(integrity()))?.len() > limit {
                return Err(locate_error!(problem(OutboxProblem::Capacity)));
            }
        }
    }
    output.push(part);
    let count = output.len() as u32;
    for part in &mut output {
        part.parts = count;
        part.id = part.expected_id()?;
    }
    Ok(output)
}
