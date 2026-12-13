//! A recorded dependency can establish a same-point output wait only with one matching native request.
use super::BlockingFrame;
use crate::activity::{ActivityLock, ActivityPoint, ActivitySession, ActivityWaitOwner, NativeBlockingOwnerContext};
use crate::wait_semantics::WaitRules;
use culprit_model::{
    ActivityKey, Result,
    blocking::{OutputBlockingIssue, OutputBlockingStatus},
    error_detail::CollectionStop,
    plan::digest,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum OutputBlockingDependency<Relation> {
    /// Native blocker/session edge only. Exact held lock, mode and acquiring statement remain unknown.
    NativeSession,
    GrantedRelation {
        resource: Relation,
        requested_mode: String,
        granted_modes: Vec<String>,
    },
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct OutputBlockingCase<Relation> {
    pub key: String,
    pub observed_at: String,
    pub waiter: ActivityKey,
    pub owner: NativeBlockingOwnerContext,
    pub dependency: OutputBlockingDependency<Relation>,
    pub object_label: Option<String>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct OutputBlockingEvidence<Relation> {
    pub status: OutputBlockingStatus,
    pub cases: Vec<OutputBlockingCase<Relation>>,
    pub issues: Vec<OutputBlockingIssue>,
}

/// The native lock owner decides which dependency the captured lock recorded.
pub struct OutputPoint<'a, Relation> {
    pub observed_at: &'a str,
    pub owner: &'a NativeBlockingOwnerContext,
    pub kind: OutputBlockingDependency<Relation>,
}

pub trait OutputLock: ActivityLock {
    type Relation;
    fn output_for(
        &self,
        owner: &ActivityWaitOwner,
    ) -> std::result::Result<Option<OutputPoint<'_, Self::Relation>>, OutputBlockingIssue>;
}

impl<S: ActivitySession, L: OutputLock> BlockingFrame<'_, ActivityPoint<S, L>> {
    pub fn output_blocking(
        &self,
        waiter: &ActivityKey,
        rules: &WaitRules,
    ) -> Result<OutputBlockingEvidence<L::Relation>> {
        let mut issues = BTreeSet::new();
        let mut cases = Vec::new();
        if !self.qualified {
            issues.insert(OutputBlockingIssue::UnqualifiedOriginal);
        }
        if !self.read_complete {
            issues.insert(OutputBlockingIssue::IncompleteRead);
        }
        if issues.is_empty() {
            let Some(row) = self.index.by_key().get(waiter).filter(|row| row.waiting_on_lock == Some(true)) else {
                return Ok(OutputBlockingEvidence {
                    status: OutputBlockingStatus::Unavailable,
                    cases,
                    issues: vec![OutputBlockingIssue::PointChanged],
                });
            };
            for edge in self
                .index
                .blocking_observations()
                .iter()
                .filter(|edge| edge.waiter == *waiter && !edge.reports_waiter_session_id())
            {
                if !edge.owner_observed || edge.owner.session().is_none() {
                    issues.insert(OutputBlockingIssue::OwnerContextMissing);
                    continue;
                }
                let Some(point) = dependency(row, &edge.owner, &mut issues) else { continue };
                if let Some(case) = self.qualify(rules, waiter, point, &mut issues)? {
                    cases.push(case);
                }
            }
        }
        let status = if !cases.is_empty() {
            OutputBlockingStatus::Observed
        } else if issues.is_empty() {
            OutputBlockingStatus::NotEstablished
        } else {
            OutputBlockingStatus::Unavailable
        };
        Ok(OutputBlockingEvidence { status, cases, issues: issues.into_iter().collect() })
    }
    fn qualify(
        &self,
        rules: &WaitRules,
        waiter: &ActivityKey,
        point: Dependency<'_, L::Relation>,
        issues: &mut BTreeSet<OutputBlockingIssue>,
    ) -> Result<Option<OutputBlockingCase<L::Relation>>> {
        let Dependency { point, label } = point;
        let owner = point.owner;
        if !owner.complete_request_population || owner.current_requests.is_none() {
            issues.insert(OutputBlockingIssue::UnknownRequestPopulation);
            return Ok(None);
        }
        if owner.current_requests.as_deref() != Some("1") {
            if owner.current_requests.as_deref() != Some("0") {
                issues.insert(OutputBlockingIssue::MultipleCurrentRequests);
            }
            return Ok(None);
        }
        if !owner.has_single_current_request() || owner.statement.is_none() {
            issues.insert(OutputBlockingIssue::UnqualifiedStatement);
            return Ok(None);
        }
        let actor = owner.actor.as_ref().ok_or_else(invalid_output)?;
        // A session-only or idle participant cannot confirm the active point from the wait edge.
        let known = self.index.by_session().get(&actor.session);
        if !matches!(known.map(Vec::as_slice), Some([row]) if owner.matches_row(*row, self.index)) {
            issues.insert(OutputBlockingIssue::PointChanged);
            return Ok(None);
        }
        let Some(native) = owner.native_wait.as_deref() else {
            issues.insert(OutputBlockingIssue::UnknownNativeWait);
            return Ok(None);
        };
        if rules.mechanism(native) != Some(culprit_model::waits::WaitMechanism::ClientResultOutput) {
            return Ok(None);
        }
        let bytes = serde_json::to_vec(&("native-output-blocking-v1", self.scope_id, point.observed_at, waiter, owner))
            .map_err(|_| invalid_output())?;
        Ok(Some(OutputBlockingCase {
            key: digest(&bytes),
            observed_at: point.observed_at.into(),
            waiter: waiter.clone(),
            owner: owner.clone(),
            dependency: point.kind,
            object_label: label,
        }))
    }
}

struct Dependency<'a, R> {
    point: OutputPoint<'a, R>,
    label: Option<String>,
}

fn dependency<'a, S, L: OutputLock>(
    waiter: &'a ActivityPoint<S, L>,
    owner: &ActivityWaitOwner,
    issues: &mut BTreeSet<OutputBlockingIssue>,
) -> Option<Dependency<'a, L::Relation>> {
    let mut found = None;
    let mut ambiguous = false;
    for lock in waiter.wait.iter().flat_map(|wait| wait.resources.iter().flatten()) {
        let Some(native) = lock.native.as_deref() else { continue };
        match native.output_for(owner) {
            Ok(Some(point)) => {
                if found.is_some() {
                    ambiguous = true;
                    continue;
                }
                let label = match &point.kind {
                    OutputBlockingDependency::GrantedRelation { .. } => lock.object.clone(),
                    OutputBlockingDependency::NativeSession => None,
                };
                found = Some(Dependency { point, label });
            }
            Ok(None) => {}
            Err(issue) => {
                issues.insert(issue);
            }
        }
    }
    if ambiguous {
        issues.insert(OutputBlockingIssue::PointChanged);
        return None;
    }
    if found.is_none() {
        issues.insert(OutputBlockingIssue::NativeDetailsNotRecorded);
    }
    found
}

fn invalid_output() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
