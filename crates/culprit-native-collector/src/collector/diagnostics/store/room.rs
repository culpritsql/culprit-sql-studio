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

/// What the polls remember goes with the first ones, and each incident is whole in one part.
pub(super) fn checkpoint_parts(
    checkpoint: &DiagnosticCheckpoint,
    budget: &CollectionBudget,
) -> Result<Vec<DiagnosticCheckpointPart>> {
    let too_large = || locate_error!(problem(OutboxProblem::Capacity), "diagnostic.commit.part_size");
    let limit = (budget.page_bytes as usize).checked_sub(ENVELOPE_ALLOWANCE_BYTES).ok_or_else(too_large)?;
    let empty = |part: usize| DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: checkpoint.controller_version,
        target: checkpoint.target.clone(),
        input: checkpoint.input.clone(),
        part: part as u32,
        parts: MAX_DIAGNOSTIC_EPISODES as u32,
        watch: None,
        ended: vec![],
        recorded: vec![],
        episodes: vec![],
    };
    let mut parts = Vec::new();
    let mut part = DiagnosticCheckpointPart {
        watch: checkpoint.watch.clone(),
        ended: checkpoint.ended.clone(),
        recorded: checkpoint.recorded.clone(),
        ..empty(0)
    };
    let mut bytes = json_size(&part, limit).map_err(|_| too_large())?;
    for episode in &checkpoint.episodes {
        // With the comma before it.
        let own = json_size(episode, limit).map_err(|_| too_large())? + 1;
        if bytes + own > limit {
            let next = empty(parts.len() + 1);
            bytes = json_size(&next, limit).map_err(|_| too_large())?;
            parts.push(std::mem::replace(&mut part, next));
        }
        if bytes + own > limit {
            return Err(too_large());
        }
        bytes += own;
        part.episodes.push(episode.clone());
    }
    parts.push(part);
    let count = parts.len() as u32;
    for part in &mut parts {
        part.parts = count;
        part.id = part.expected_id()?;
    }
    Ok(parts)
}
