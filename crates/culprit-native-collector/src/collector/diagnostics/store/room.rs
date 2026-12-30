//! What the incidents of one database may take in the saved state, in one step and in one row, and who gives way when
//! that isn't enough.
use super::*;
use culprit_model::{
    error_detail::{DeliveryProblem, OutboxProblem},
    serialization::json_size,
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, MAX_DIAGNOSTIC_EPISODES, blocking::MAX_WATCHES_BYTES,
    collector_diagnostics::forget_oldest,
};
use std::cmp::Reverse;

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

/// So much of the state belongs to what the polls remember, also when they remember less. That grows with a sample, and
/// a state full of incidents would otherwise refuse the whole sample for it. The polls of all servers take the most.
pub(super) const MEMORY_BYTES: i64 = 512 * 1024;
const _: () = assert!(MAX_WATCHES_BYTES as i64 + 128 * 1024 <= MEMORY_BYTES);

/// Incidents that may go leave until the state and the step fit. If they still don't, the steps are named that have to
/// give way so that all others can be saved. No active incident ends for the lack of room.
pub(super) fn make_room(
    previous: Option<&DiagnosticCheckpoint>,
    update: &mut DiagnosticUpdate,
) -> std::result::Result<(), Unfit> {
    let mut taken = Taken::by(update).map_err(Unfit::Diagnosis)?;
    while !taken.fits() && forget_oldest(&mut update.checkpoint.episodes) {
        taken.keep(&update.checkpoint.episodes);
    }
    if taken.fits() {
        return Ok(());
    }
    let steps = giving_way(previous, update, &taken).map_err(Unfit::Diagnosis)?;
    let without_room = who_waits(&mut taken, steps);
    Err(if taken.fits() { Unfit::Incidents(without_room) } else { Unfit::Diagnosis(no_room()) })
}

fn who_waits(taken: &mut Taken, mut steps: Vec<GivesWay<'_>>) -> BTreeMap<String, StepRefused> {
    steps.sort_by_key(|one| one.turn);
    let waits = steps.into_iter().filter(|one| taken.give_up(one));
    waits.map(|one| (one.incident.to_owned(), StepRefused::NoRoom)).collect()
}

/// For a diagnosis that is too large although nothing more can be left out, and for whoever only asks for an error.
pub(super) fn no_room() -> Error {
    locate_error!(DeliveryProblem::Capacity.error(), "diagnostic.commit.size")
}

/// The bytes that a diagnosis takes. Each incident and each step is measured once.
struct Taken {
    /// Each incident in the saved state.
    incidents: BTreeMap<String, i64>,
    /// Each step, with the older state of an incident that it goes on from.
    steps: BTreeMap<String, i64>,
    state: i64,
    /// A step repeats the whole state.
    step: i64,
}

impl Taken {
    fn by(update: &mut DiagnosticUpdate) -> Result<Self> {
        let incidents = update.checkpoint.episodes.iter().map(|episode| Ok((episode.id.clone(), bytes(episode)?)));
        let incidents = incidents.collect::<Result<BTreeMap<_, _>>>()?;
        let mut steps = BTreeMap::<String, i64>::new();
        for revision in &update.revisions {
            *steps.entry(revision.episode.id.clone()).or_default() += bytes(revision)?;
        }
        for closed in &update.historical_episodes {
            *steps.entry(closed.id.clone()).or_default() += bytes(closed)?;
        }
        let (memory, beside) = without_incidents(update)?;
        let state = memory.max(MEMORY_BYTES) + incidents.values().sum::<i64>();
        let step = beside + state + steps.values().sum::<i64>();
        Ok(Self { incidents, steps, state, step })
    }

    fn fits(&self) -> bool {
        self.state <= MAX_CHECKPOINT_BYTES as i64 && self.step <= stored::MAX_UPDATE_BYTES as i64
    }

    /// Only these incidents are left in the state.
    fn keep(&mut self, incidents: &[DiagnosticEpisode]) {
        let kept = incidents.iter().map(|episode| episode.id.as_str()).collect::<BTreeSet<_>>();
        let mut freed = 0;
        self.incidents.retain(|id, bytes| {
            let stays = kept.contains(id.as_str());
            freed += if stays { 0 } else { *bytes };
            stays
        });
        self.state -= freed;
        self.step -= freed;
    }

    /// False if there is room enough by now, or if this one doesn't help where it's missing.
    fn give_up(&mut self, one: &GivesWay<'_>) -> bool {
        let state_helps = self.state > MAX_CHECKPOINT_BYTES as i64 && one.in_state > 0;
        let step_helps = self.step > stored::MAX_UPDATE_BYTES as i64 && one.in_step > 0;
        if state_helps || step_helps {
            self.state -= one.in_state;
            self.step -= one.in_step;
        }
        state_helps || step_helps
    }
}

/// What the polls remember, and what a step has beside the state. The update is the same afterwards.
fn without_incidents(update: &mut DiagnosticUpdate) -> Result<(i64, i64)> {
    let incidents = std::mem::take(&mut update.checkpoint.episodes);
    let closed = std::mem::take(&mut update.historical_episodes);
    let revisions = std::mem::take(&mut update.revisions);
    let sizes = bytes(&update.checkpoint).and_then(|memory| Ok((memory, bytes(&*update)? - memory)));
    (update.checkpoint.episodes, update.historical_episodes, update.revisions) = (incidents, closed, revisions);
    sizes
}

/// With the comma behind it.
fn bytes(value: &impl serde::Serialize) -> Result<i64> {
    let size = json_size(value, usize::MAX).map_err(|_| locate_error!(integrity()))?;
    Ok(i64::try_from(size).unwrap_or(i64::MAX).saturating_add(1))
}

/// An incident whose step can wait, and how many bytes that frees. Its state then stays as it was, which can also take
/// more than the new one.
struct GivesWay<'a> {
    turn: Turn,
    incident: &'a str,
    in_state: i64,
    in_step: i64,
}

/// Whose step gives way first. An end and a state that got smaller make room themselves, so they come last. The next
/// sample tries again.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Turn {
    /// A new incident doesn't open. The update has the worst first, so its last one goes first.
    New(Reverse<usize>),
    /// The one that grew most.
    Grew(Reverse<i64>),
    /// The one with the largest step.
    Changed(Reverse<i64>),
    Ended(Reverse<i64>),
}

fn giving_way<'a>(
    previous: Option<&DiagnosticCheckpoint>,
    update: &'a DiagnosticUpdate,
    taken: &Taken,
) -> Result<Vec<GivesWay<'a>>> {
    let before = previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes);
    let before = before.map(|episode| (episode.id.as_str(), episode)).collect::<BTreeMap<_, _>>();
    let mut steps = Vec::new();
    for (place, revision) in update.revisions.iter().enumerate() {
        let (episode, incident) = (&revision.episode, revision.episode.id.as_str());
        let of = |sizes: &BTreeMap<String, i64>| sizes.get(incident).copied().unwrap_or_default();
        let was = before.get(incident).map(|episode| bytes(*episode)).transpose()?.unwrap_or_default();
        let in_state = of(&taken.incidents) - was;
        let in_step = of(&taken.steps) + in_state;
        let turn = if revision.previous_revision.is_none() {
            Turn::New(Reverse(place))
        } else if episode.lifecycle.has_ended() {
            Turn::Ended(Reverse(in_step))
        } else if in_state > 0 {
            Turn::Grew(Reverse(in_state))
        } else {
            Turn::Changed(Reverse(in_step))
        };
        steps.push(GivesWay { turn, incident, in_state, in_step });
    }
    Ok(steps)
}

/// Room for what the file adds to each row. The encoder still admits every final row.
const ENVELOPE_ALLOWANCE_BYTES: usize = 2048;

/// What the diagnosis needs beside its evidence. It reads nothing, so an error is about the diagnosis alone. A step
/// that doesn't fit into a row never will, so that breaks a rule.
pub(super) fn sized(
    input: &DiagnosticInput,
    update: &DiagnosticUpdate,
) -> std::result::Result<(CollectionRequest, Vec<DiagnosticCheckpointPart>), Unfit> {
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
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![],
    };
    let mut parts = Vec::new();
    let mut part = DiagnosticCheckpointPart {
        watches: checkpoint.watches.clone(),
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

#[cfg(test)]
mod tests;
