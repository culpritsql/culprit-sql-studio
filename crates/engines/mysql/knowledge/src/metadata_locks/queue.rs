//! A same-table request, pending exclusive and granted holder are candidate context.
//! Neither Performance Schema flavor records the pending-blocker edge.
use super::{
    MysqlMetadataLockAvailability, MysqlMetadataLockPoint, MysqlMetadataLockResource, MysqlMetadataLockTicket, unsigned,
};
use crate::invalid;
use culprit_model::{
    ActivityKey, Result,
    blocking::{MetadataQueueCandidateActor, MetadataQueueIssue, MetadataQueueStatus},
    identity::BlockingRequestState,
    plan::digest,
    time::canonical_time,
    valid_digest,
};
use culprit_protocol::{MAX_BLOCKING_PARTICIPANTS, MAX_NATIVE_RELATION_LOCK_MODES};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

const EXCLUSIVE: &str = "EXCLUSIVE";
const DURATIONS: [&str; 3] = ["STATEMENT", "TRANSACTION", "EXPLICIT"];

/// The host owns the cross-engine queue result and its native cascade union.
pub trait MetadataLockQueueEvidence {
    fn from_tickets(
        status: MetadataQueueStatus,
        candidates: Vec<MetadataQueueCandidate>,
        issues: Vec<MetadataQueueIssue>,
    ) -> Self;
    fn status(&self) -> MetadataQueueStatus;
    fn candidates(&self) -> &[MetadataQueueCandidate];
    fn issues(&self) -> &[MetadataQueueIssue];
    fn has_cascades(&self) -> bool;
}

pub(crate) fn valid_projection(
    evidence: &impl MetadataLockQueueEvidence,
    source_scope: &str,
    subject: &ActivityKey,
    cohort: &BTreeSet<&ActivityKey>,
) -> bool {
    evidence.status() == MetadataQueueStatus::Unavailable
        && !evidence.has_cascades()
        && evidence.issues().contains(&MetadataQueueIssue::PendingBlockerNotExposed)
        && match evidence.candidates() {
            [] => true,
            [candidate] => candidate.belongs_to(source_scope, subject, cohort),
            _ => false,
        }
}

fn candidate_key(
    source_scope: &str,
    observed_at: &str,
    subject: &ActivityKey,
    resource: &MysqlMetadataLockResource,
) -> Result<String> {
    serde_json::to_vec(&("metadata-ticket-candidate-v1", source_scope, observed_at, subject, resource))
        .map(|bytes| digest(&bytes))
        .map_err(|_| invalid())
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MetadataQueueCandidate {
    pub key: String,
    pub observed_at: String,
    pub resource: MysqlMetadataLockResource,
    pub affected: ActivityKey,
    pub requested_mode: String,
    pub pending_exclusive: Vec<MetadataQueueCandidateActor>,
    pub granted_holders: Vec<MetadataQueueCandidateActor>,
}

impl MetadataQueueCandidate {
    fn belongs_to(&self, source_scope: &str, subject: &ActivityKey, cohort: &BTreeSet<&ActivityKey>) -> bool {
        self.is_valid()
            && self.affected == *subject
            && cohort.contains(subject)
            && self.participants().all(|actor| cohort.contains(&actor.actor))
            && candidate_key(source_scope, &self.observed_at, subject, &self.resource).is_ok_and(|key| key == self.key)
    }

    fn participants(&self) -> impl Iterator<Item = &MetadataQueueCandidateActor> {
        self.pending_exclusive.iter().chain(&self.granted_holders)
    }

    pub fn is_valid(&self) -> bool {
        let mut participants = BTreeSet::new();
        let valid_actor = |actor: &MetadataQueueCandidateActor| {
            actor.actor.is_valid()
                && actor.actor != self.affected
                && !actor.modes.is_empty()
                && actor.modes.len() <= MAX_NATIVE_RELATION_LOCK_MODES
                && actor.modes.iter().all(|mode| known_mode(mode))
                && !actor.durations.is_empty()
                && actor.durations.len() <= DURATIONS.len()
                && actor.durations.iter().all(|duration| known_duration(duration))
                && !actor.requesting_events.is_empty()
                && actor.requesting_events.len() <= MAX_BLOCKING_PARTICIPANTS as usize
                && actor.requesting_events.iter().all(|id| unsigned(id, true))
        };
        valid_digest(&self.key)
            && canonical_time(&self.observed_at).is_ok()
            && self.resource.is_valid()
            && self.affected.is_valid()
            && self.affected.request.is_some()
            && known_mode(&self.requested_mode)
            && !self.pending_exclusive.is_empty()
            && !self.granted_holders.is_empty()
            && self.pending_exclusive.len() + self.granted_holders.len() < MAX_BLOCKING_PARTICIPANTS as usize
            && self.participants().all(|actor| participants.insert(&actor.actor) && valid_actor(actor))
            && self.pending_exclusive.iter().all(|actor| actor.modes.iter().all(|mode| mode == EXCLUSIVE))
    }
}

fn known_mode(value: &str) -> bool {
    matches!(
        value,
        "SHARED"
            | "SHARED_HIGH_PRIO"
            | "SHARED_READ"
            | "SHARED_WRITE"
            | "SHARED_WRITE_LOW_PRIO"
            | "SHARED_UPGRADABLE"
            | "SHARED_READ_ONLY"
            | "SHARED_NO_WRITE"
            | "SHARED_NO_READ_WRITE"
            | EXCLUSIVE
    )
}
fn known_duration(value: &str) -> bool {
    DURATIONS.contains(&value)
}

/// Ticket selection needs the authenticated frame's membership and scope, never other activity rows.
pub fn explain<Evidence: MetadataLockQueueEvidence>(
    point: Option<&MysqlMetadataLockPoint>,
    request_end: BlockingRequestState,
    read_complete: bool,
    qualified_original: bool,
    qualified_member: impl Fn(&ActivityKey) -> bool,
    source_scope: impl FnOnce() -> Result<String>,
) -> Result<Evidence> {
    let mut issues = BTreeSet::new();
    if !read_complete {
        issues.insert(MetadataQueueIssue::IncompleteRead);
    }
    if !qualified_original {
        issues.insert(MetadataQueueIssue::UnqualifiedOriginal);
    }
    let mut candidates = Vec::new();
    if let Some(point) = point {
        if !point.subject_matches || !point.subject_settled || request_end != BlockingRequestState::SameStatement {
            issues.insert(MetadataQueueIssue::PointChanged);
        }
        if point.availability == MysqlMetadataLockAvailability::Limited || !point.snapshot_complete {
            issues.insert(MetadataQueueIssue::LockEvidenceLimited);
        } else if point.availability != MysqlMetadataLockAvailability::Observed {
            issues.insert(MetadataQueueIssue::NativeVisibilityUnavailable);
        }
        if issues.is_empty()
            && let Some(candidate) = select(point, qualified_member, source_scope, &mut issues)?
        {
            candidates.push(candidate);
        }
    } else {
        issues.insert(MetadataQueueIssue::NativeDetailsNotRecorded);
    }
    issues.insert(MetadataQueueIssue::PendingBlockerNotExposed);
    Ok(Evidence::from_tickets(MetadataQueueStatus::Unavailable, candidates, issues.into_iter().collect()))
}

fn select(
    point: &MysqlMetadataLockPoint,
    qualified_member: impl Fn(&ActivityKey) -> bool,
    source_scope: impl FnOnce() -> Result<String>,
    issues: &mut BTreeSet<MetadataQueueIssue>,
) -> Result<Option<MetadataQueueCandidate>> {
    let qualified = |ticket: &MysqlMetadataLockTicket| {
        ticket.is_qualified_actor() && ticket.actor.as_ref().is_some_and(&qualified_member)
    };
    let mut roots = point
        .tickets
        .iter()
        .filter(|ticket| ticket.actor.as_ref() == Some(&point.subject) && ticket.status == "PENDING");
    let (Some(root), None) = (roots.next(), roots.next()) else {
        issues.insert(MetadataQueueIssue::UnknownModeOrEdge);
        return Ok(None);
    };
    if !qualified(root) || !known_mode(&root.mode) || !known_duration(&root.duration) {
        issues.insert(MetadataQueueIssue::UnqualifiedParticipant);
        return Ok(None);
    }
    let same = point.tickets.iter().filter(|ticket| ticket.resource == root.resource);
    let Some((gates, holders)) = ticket_actors(&point.subject, same, qualified, issues) else {
        return Ok(None);
    };
    Ok(Some(MetadataQueueCandidate {
        key: candidate_key(&source_scope()?, &point.observed_at, &point.subject, &root.resource)?,
        observed_at: point.observed_at.clone(),
        resource: root.resource.clone(),
        affected: point.subject.clone(),
        requested_mode: root.mode.clone(),
        pending_exclusive: gates,
        granted_holders: holders,
    }))
}

fn ticket_actors<'a>(
    subject: &ActivityKey,
    same_resource: impl Iterator<Item = &'a MysqlMetadataLockTicket>,
    qualified: impl Fn(&MysqlMetadataLockTicket) -> bool,
    issues: &mut BTreeSet<MetadataQueueIssue>,
) -> Option<(Vec<MetadataQueueCandidateActor>, Vec<MetadataQueueCandidateActor>)> {
    let mut pending = BTreeMap::<ActivityKey, Vec<&MysqlMetadataLockTicket>>::new();
    let mut granted = BTreeMap::<ActivityKey, Vec<&MysqlMetadataLockTicket>>::new();
    for ticket in same_resource {
        let Some(actor) = ticket.actor.as_ref() else {
            issues.insert(MetadataQueueIssue::UnqualifiedParticipant);
            continue;
        };
        if actor == subject {
            continue;
        }
        if !qualified(ticket) {
            issues.insert(MetadataQueueIssue::UnqualifiedParticipant);
            continue;
        }
        if !known_mode(&ticket.mode)
            || !known_duration(&ticket.duration)
            || !matches!(ticket.status.as_str(), "GRANTED" | "PENDING")
        {
            issues.insert(MetadataQueueIssue::UnknownModeOrEdge);
            continue;
        }
        if ticket.duration == "TRANSACTION" && ticket.transaction.as_ref().is_none_or(|event| !event.is_active()) {
            issues.insert(MetadataQueueIssue::NativeLifetimeNotRecorded);
        }
        match ticket.status.as_str() {
            "PENDING" if ticket.mode == EXCLUSIVE => pending.entry(actor.clone()).or_default().push(ticket),
            "GRANTED" => granted.entry(actor.clone()).or_default().push(ticket),
            _ => {}
        }
    }
    if pending.keys().any(|key| granted.contains_key(key)) {
        issues.insert(MetadataQueueIssue::MixedGrantedAndPending);
    }
    let holders = granted
        .into_iter()
        .filter(|(actor, _)| !pending.contains_key(actor))
        .map(|(actor, tickets)| actor_case(actor, &tickets))
        .collect::<Vec<_>>();
    let gates = pending.into_iter().map(|(actor, tickets)| actor_case(actor, &tickets)).collect::<Vec<_>>();
    (!gates.is_empty() && !holders.is_empty()).then_some((gates, holders))
}

fn actor_case(actor: ActivityKey, tickets: &[&MysqlMetadataLockTicket]) -> MetadataQueueCandidateActor {
    MetadataQueueCandidateActor {
        actor,
        modes: tickets.iter().map(|ticket| ticket.mode.clone()).collect::<BTreeSet<_>>().into_iter().collect(),
        durations: tickets.iter().map(|ticket| ticket.duration.clone()).collect::<BTreeSet<_>>().into_iter().collect(),
        requesting_events: tickets
            .iter()
            .filter_map(|ticket| ticket.owner_event_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    }
}
