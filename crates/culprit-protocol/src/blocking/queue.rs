//! Point-only native queue proof. Display labels, current SQL and wait durations authorize no edge.
use super::BlockingFrame;
use crate::activity::{ActivityLock, ActivityPoint, ActivitySession, ActivityWaitOwner, NativeRelationLockEdge};
use culprit_model::{
    ActivityKey, Result,
    blocking::{MetadataQueueAffected, MetadataQueueHolder, MetadataQueueIssue, MetadataQueueStatus},
    error_detail::CollectionStop,
    plan::digest,
    time::canonical_time,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MetadataQueueCascade<Resource> {
    pub key: String,
    pub observed_at: String,
    pub resource: Resource,
    /// Native name captured with this point; never a historical/current schema or action authority.
    pub object_label: Option<String>,
    pub gatekeeper: ActivityKey,
    pub requested_mode: String,
    pub holders: Vec<MetadataQueueHolder>,
    pub affected: Vec<MetadataQueueAffected>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MetadataQueueEvidence<Resource, Candidate> {
    pub status: MetadataQueueStatus,
    pub candidates: Vec<Candidate>,
    pub cascades: Vec<MetadataQueueCascade<Resource>>,
    pub issues: Vec<MetadataQueueIssue>,
}

impl<Resource, Candidate> MetadataQueueEvidence<Resource, Candidate> {
    pub fn affecting<'a>(
        &'a self,
        waiter: &'a ActivityKey,
    ) -> impl Iterator<Item = &'a MetadataQueueCascade<Resource>> {
        self.cascades.iter().filter(move |case| case.affected.iter().any(|affected| &affected.actor == waiter))
    }
}

/// A native point plus its coverage verdicts. The display label is attached by the authenticated lock.
pub struct QueuePoint<Resource> {
    pub observed_at: String,
    pub object_label: Option<String>,
    pub settled_at: Option<String>,
    pub participant_matches: bool,
    pub unavailable_issue: Option<MetadataQueueIssue>,
    pub resource: Option<Resource>,
    pub requested_mode: Option<String>,
    pub snapshot_rows: u32,
    pub snapshot_limit: u32,
    pub snapshot_complete: bool,
    pub blockers_complete: bool,
    pub blockers: Vec<QueueEdge>,
}
/// Each edge reports the native owner and the modes the engine judged to conflict.
pub struct QueueEdge {
    pub actor: Option<ActivityKey>,
    pub native_owner: ActivityWaitOwner,
    pub waiting_mode: Option<String>,
    pub conflicting_granted_modes: Vec<String>,
    pub relation: NativeRelationLockEdge,
}

/// The engine supplies eligibility and exact native mode conflicts for its lock format.
pub trait QueueLock: ActivityLock {
    type Resource: Clone + Eq + Serialize;
    fn queue_point(&self) -> Option<QueuePoint<Self::Resource>>;
}

fn point<S, L: QueueLock>(row: &ActivityPoint<S, L>) -> Option<QueuePoint<L::Resource>> {
    let mut points = row.wait.as_ref()?.resources.as_ref()?.iter().filter_map(|resource| {
        let mut point = resource.native.as_deref()?.queue_point()?;
        point.object_label = resource.object.clone();
        Some(point)
    });
    let point = points.next()?;
    points.next().is_none().then_some(point)
}

impl<S: ActivitySession, L: QueueLock> BlockingFrame<'_, ActivityPoint<S, L>> {
    pub fn metadata_queue<Candidate>(&self) -> Result<MetadataQueueEvidence<L::Resource, Candidate>> {
        let mut issues = BTreeSet::new();
        if !self.qualified {
            issues.insert(MetadataQueueIssue::UnqualifiedOriginal);
        }
        if !self.read_complete {
            issues.insert(MetadataQueueIssue::IncompleteRead);
        }
        let mut cases = BTreeMap::new();
        if issues.is_empty() {
            let points = self.points(&mut issues);
            for (victim_key, victim) in &points {
                self.append_cascades(victim_key, victim, &points, &mut cases, &mut issues)?;
            }
        }
        for case in cases.values_mut() {
            case.affected.sort_by(|a, b| a.actor.cmp(&b.actor));
            case.affected.dedup_by(|a, b| a.actor == b.actor);
        }
        let status = if !cases.is_empty() {
            MetadataQueueStatus::Observed
        } else if issues.is_empty() {
            MetadataQueueStatus::NotEstablished
        } else {
            MetadataQueueStatus::Unavailable
        };
        Ok(MetadataQueueEvidence {
            status,
            candidates: vec![],
            cascades: cases.into_values().collect(),
            issues: issues.into_iter().collect(),
        })
    }
    fn points(&self, issues: &mut BTreeSet<MetadataQueueIssue>) -> BTreeMap<ActivityKey, QueuePoint<L::Resource>> {
        let mut points = BTreeMap::new();
        for row in self.index.by_key().values().filter(|row| row.waiting_on_lock == Some(true)) {
            let issue = match point(row) {
                Some(point) if point.unavailable_issue.is_some() => point.unavailable_issue,
                Some(point) if !point.participant_matches => Some(MetadataQueueIssue::PointChanged),
                Some(point) if !point.snapshot_complete || !point.blockers_complete => {
                    Some(MetadataQueueIssue::LockEvidenceLimited)
                }
                Some(point) if point.resource.is_none() => Some(MetadataQueueIssue::UnsupportedResource),
                Some(point) => {
                    points.insert(row.key.clone(), point);
                    None
                }
                None => Some(MetadataQueueIssue::NativeDetailsNotRecorded),
            };
            if let Some(issue) = issue {
                issues.insert(issue);
            }
        }
        points
    }
    fn append_cascades(
        &self,
        victim_key: &ActivityKey,
        victim: &QueuePoint<L::Resource>,
        points: &BTreeMap<ActivityKey, QueuePoint<L::Resource>>,
        cases: &mut BTreeMap<String, MetadataQueueCascade<L::Resource>>,
        issues: &mut BTreeSet<MetadataQueueIssue>,
    ) -> Result<()> {
        let Some(victim_row) = self.qualified_row(victim_key) else {
            issues.insert(MetadataQueueIssue::UnqualifiedParticipant);
            return Ok(());
        };
        for edge in &victim.blockers {
            if !edge_is(edge, NativeRelationLockEdge::PendingOnlyConflict, issues) {
                continue;
            }
            let Some(gate_key) = edge.actor.as_ref().filter(|key| *key != victim_key) else {
                continue;
            };
            if !reported(victim_row, edge) {
                issues.insert(MetadataQueueIssue::PointChanged);
                continue;
            }
            let Some(gate) = points.get(gate_key) else {
                issues.insert(MetadataQueueIssue::NativeDetailsNotRecorded);
                continue;
            };
            let Some(gate_row) = self.qualified_row(gate_key) else {
                issues.insert(MetadataQueueIssue::UnqualifiedParticipant);
                continue;
            };
            if !same_point(victim, gate) || edge.waiting_mode.as_ref() != gate.requested_mode.as_ref() {
                issues.insert(MetadataQueueIssue::PointChanged);
                continue;
            }
            let holders = self.holders(gate_row, gate, victim_key, issues);
            if !holders.is_empty() {
                append_case(self.scope_id, gate_row, gate, (victim_key, victim), holders, cases, issues)?;
            }
        }
        Ok(())
    }
    fn holders(
        &self,
        gate_row: &ActivityPoint<S, L>,
        gate: &QueuePoint<L::Resource>,
        victim: &ActivityKey,
        issues: &mut BTreeSet<MetadataQueueIssue>,
    ) -> Vec<MetadataQueueHolder> {
        let mut holders = Vec::new();
        for edge in &gate.blockers {
            if !edge_is(edge, NativeRelationLockEdge::GrantedConflict, issues) {
                continue;
            }
            let Some(actor) = edge.actor.as_ref().filter(|key| *key != &gate_row.key && *key != victim) else {
                continue;
            };
            if self.qualified_row(actor).is_none() {
                issues.insert(MetadataQueueIssue::UnqualifiedParticipant);
                continue;
            }
            if !reported(gate_row, edge) {
                issues.insert(MetadataQueueIssue::PointChanged);
                continue;
            }
            holders.push(MetadataQueueHolder {
                actor: actor.clone(),
                granted_modes: edge.conflicting_granted_modes.clone(),
            });
        }
        holders.sort_by(|a, b| a.actor.cmp(&b.actor));
        holders.dedup_by(|a, b| a.actor == b.actor);
        holders
    }
    fn qualified_row(&self, key: &ActivityKey) -> Option<&ActivityPoint<S, L>> {
        self.index.sole_session_member(&key.session).filter(|row| row.key == *key)
    }
}

fn append_case<S, L, R: Serialize + Clone>(
    scope_id: &str,
    gate_row: &ActivityPoint<S, L>,
    gate: &QueuePoint<R>,
    victim: (&ActivityKey, &QueuePoint<R>),
    holders: Vec<MetadataQueueHolder>,
    cases: &mut BTreeMap<String, MetadataQueueCascade<R>>,
    issues: &mut BTreeSet<MetadataQueueIssue>,
) -> Result<()> {
    let resource = gate.resource.as_ref().ok_or_else(invalid)?;
    let requested_mode = gate.requested_mode.as_ref().ok_or_else(invalid)?;
    let key = digest(
        &serde_json::to_vec(&("metadata-queue-point-v1", scope_id, &gate.observed_at, &gate_row.key, resource))
            .map_err(|_| invalid())?,
    );
    let object_label = gate.object_label.clone();
    let entry = cases.entry(key.clone()).or_insert_with(|| MetadataQueueCascade {
        key,
        observed_at: gate.observed_at.clone(),
        resource: resource.clone(),
        object_label,
        gatekeeper: gate_row.key.clone(),
        requested_mode: requested_mode.clone(),
        holders: holders.clone(),
        affected: Vec::new(),
    });
    if entry.holders != holders {
        issues.insert(MetadataQueueIssue::PointChanged);
        return Ok(());
    }
    entry.affected.push(MetadataQueueAffected {
        actor: victim.0.clone(),
        requested_mode: victim.1.requested_mode.clone().ok_or_else(invalid)?,
    });
    Ok(())
}
fn edge_is(edge: &QueueEdge, expected: NativeRelationLockEdge, issues: &mut BTreeSet<MetadataQueueIssue>) -> bool {
    match edge.relation {
        NativeRelationLockEdge::Unknown => {
            issues.insert(MetadataQueueIssue::UnknownModeOrEdge);
            false
        }
        NativeRelationLockEdge::GrantedAndPendingConflict => {
            issues.insert(MetadataQueueIssue::MixedGrantedAndPending);
            false
        }
        actual => actual == expected,
    }
}
fn reported<S, L>(row: &ActivityPoint<S, L>, edge: &QueueEdge) -> bool {
    !edge.native_owner.session().is_some_and(|owner| owner == row.key.session)
        && row.wait.as_ref().is_some_and(|wait| wait.owners.contains(&edge.native_owner))
}
fn same_point<R: PartialEq>(a: &QueuePoint<R>, b: &QueuePoint<R>) -> bool {
    a.resource == b.resource
        && a.snapshot_rows == b.snapshot_rows
        && a.snapshot_limit == b.snapshot_limit
        && matches!((canonical_time(&a.observed_at),canonical_time(&b.observed_at)), (Ok(a), Ok(b)) if a == b)
        && a.settled_at == b.settled_at
}
fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
