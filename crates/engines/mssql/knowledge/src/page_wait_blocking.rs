//! Select blocking contexts from a qualified original Activity frame.
use crate::request_work::page_waits::report::{
    PageWaitActivityReference, PageWaitBlockingBasis, PageWaitBlockingContext, PageWaitBlockingParticipation,
};
use culprit_model::{ActivityKey, MeasurementScope, Result, error_detail::CollectionStop};
use culprit_mssql_portable::reports::page_waits::PageWaitBlockingIssue as Issue;
use culprit_protocol::{
    ActivityBlockingStatus, ActivitySnapshotDescription, ActivityWaitOwner, CollectionTarget, DiagnosticEvidenceRef,
    NativeReadContext, SourcePartition,
    activity::{ActivityIndex, ActivityLock, NativeSessionDetails, RequestPoint},
};
use std::collections::{BTreeMap, BTreeSet};

/// Leave space for the original, peak, latest, result, admission and owner receipts in one revision.
pub const MAX_PAGE_WAIT_BLOCKING_CONTEXTS: usize = 64;

/// A point for a parallel task needs a database and an identified native member and generation.
pub fn owns_task_population(target: &CollectionTarget, partition: &SourcePartition, scope: MeasurementScope) -> bool {
    scope == MeasurementScope::Database
        && target.database().is_some_and(|database| database.engine == crate::ID)
        && matches!(partition, SourcePartition::InstanceLocal { .. })
        && partition.is_qualified()
}

/// Writer participants are the complete, ordered native candidate roster. A holder has just its waiting task's
/// parent. Both need the original page receipt in addition to the current result.
pub fn agrees_with_originals<'a, Receipt: Eq + 'a>(
    page: &Receipt,
    participants: &[Receipt],
    original_page: &Receipt,
    original_participants: impl Iterator<Item = &'a Receipt>,
) -> bool {
    page == original_page && participants.iter().eq(original_participants)
}

/// The original, authenticated activity read. Its positive owner context survives a partial
/// population, while request SQL requires a complete read and an established session generation.
pub struct OriginalFrame<'a, Row> {
    pub source: &'a str,
    pub native: &'a ActivitySnapshotDescription,
    pub context: &'a NativeReadContext,
    pub index: &'a ActivityIndex<'a, Row>,
    pub references: &'a BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef>,
    pub read_complete: bool,
}

impl<'a, N: NativeSessionDetails, L: ActivityLock> OriginalFrame<'a, RequestPoint<N, L>> {
    pub fn established_request(
        &self,
        key: &ActivityKey,
    ) -> Option<(&'a RequestPoint<N, L>, &'a DiagnosticEvidenceRef)> {
        if !self.read_complete
            || !self.context.has_qualified_local_owner()
            || !self.index.has_session_generation_authority(&key.session)
        {
            return None;
        }
        Some((*self.index.by_key().get(key)?, *self.references.get(key)?))
    }

    pub fn participation(&self, waiter: &ActivityKey, parallel_task: bool) -> Result<PageWaitBlockingParticipation> {
        let Some(parent) = self.index.by_key().get(waiter) else {
            if self.read_complete {
                return Err(CollectionStop::InvalidPage.error());
            }
            let mut unavailable = PageWaitBlockingParticipation::unavailable();
            unavailable.issues.push(Issue::ReadIncomplete);
            return Ok(unavailable);
        };
        let mut participation = PageWaitBlockingParticipation {
            basis: Some(PageWaitBlockingBasis {
                source: self.source.to_owned(),
                context: self.context.clone(),
                native_epoch: self.native.epoch.clone(),
                observed_at: self.native.at.clone(),
                source_state: self.native.coverage.state,
                read_complete: self.read_complete,
                waiter: self.reference(parent),
            }),
            reported_owners: vec![],
            contexts: vec![],
            context_count: 0,
            issues: vec![],
        };
        if !self.read_complete {
            participation.issues.push(Issue::ReadIncomplete);
        }
        if !self.native.coverage.complete_scope {
            participation.issues.push(Issue::NativePopulationPartial);
        }
        if parallel_task {
            participation.issues.push(Issue::ParallelTaskUnresolved);
            return Ok(participation);
        }
        participation.reported_owners = parent.wait.as_ref().map(|wait| wait.owners.clone()).unwrap_or_default();
        if !self.context.has_qualified_local_owner() || self.native.epoch.is_none() {
            participation.issues.push(Issue::NativeScopeUnqualified);
        } else if parent.blocking_status != ActivityBlockingStatus::Known || participation.reported_owners.is_empty() {
            participation.issues.push(Issue::WaitOwnerUnavailable);
        } else {
            self.add_contexts(&mut participation, waiter);
        }
        Ok(participation)
    }

    fn reference(&self, row: &RequestPoint<N, L>) -> PageWaitActivityReference {
        PageWaitActivityReference {
            activity: row.key.clone(),
            statement: row.statement_identity.clone(),
            evidence: self.references.get(&row.key).copied().cloned(),
        }
    }

    fn add_contexts(&self, participation: &mut PageWaitBlockingParticipation, waiter: &ActivityKey) {
        let mut sessions = BTreeSet::new();
        let mut issue = |reason| {
            if !participation.issues.contains(&reason) {
                participation.issues.push(reason);
            }
        };
        for owner in &participation.reported_owners {
            if let Some(session) = owner.session() {
                sessions.insert(session);
            } else if matches!(owner, ActivityWaitOwner::Session { generation: None, .. }) {
                issue(Issue::OwnerGenerationUnavailable);
            } else {
                issue(Issue::WaitOwnerUnavailable);
            }
        }
        for session in sessions {
            if session == waiter.session {
                issue(Issue::SelfReference);
                continue;
            }
            if self.index.session_generation_is_disqualified(&session) {
                issue(Issue::OwnerGenerationUnavailable);
                continue;
            }
            let Some(rows) = self.index.by_session().get(&session) else {
                issue(Issue::OwnerContextUnavailable);
                continue;
            };
            if rows.iter().filter(|row| row.key.request.is_some()).count() > 1 {
                issue(Issue::MultipleOwnerContexts);
            }
            participation.context_count += rows.len() as u32;
            if participation.context_count as usize <= MAX_PAGE_WAIT_BLOCKING_CONTEXTS {
                participation.contexts.extend(rows.iter().map(|row| PageWaitBlockingContext {
                    reference: self.reference(row),
                    scope: row.scope,
                    state: row.state.clone(),
                    command: row.command.clone(),
                }));
            }
        }
        if participation.context_count as usize > MAX_PAGE_WAIT_BLOCKING_CONTEXTS {
            participation.contexts.clear();
            issue(Issue::ContextsLimited);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request_work::page_waits::{PageWaitRelation, PageWaitRequestState, RequestPageEvidence};
    use culprit_model::{DatabaseIdentity, EngineId, NativeIdentity, SharedResourceIdentity, SharedResourceKind};

    #[test]
    fn task_population_requires_a_qualified_local_database() {
        let target = |engine| DatabaseIdentity::server(engine, "orders", "server.test", 1433, None).into();
        let member = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("deployment"),
            native: NativeIdentity::new("instance"),
        };
        let scope = MeasurementScope::Database;
        let local = SourcePartition::InstanceLocal { member: Some(member.clone()), epoch: Some("generation".into()) };
        assert!(owns_task_population(&target(crate::ID), &local, scope));
        assert!(!owns_task_population(&target(EngineId::from_static("test-extension")), &local, scope));
        assert!(!owns_task_population(&CollectionTarget::Shared(member.clone()), &local, scope));
        assert!(!owns_task_population(&target(crate::ID), &local, MeasurementScope::Server));
        assert!(!owns_task_population(&target(crate::ID), &SourcePartition::Target, scope));
        let missing_generation = SourcePartition::InstanceLocal { member: Some(member), epoch: None };
        assert!(!owns_task_population(&target(crate::ID), &missing_generation, scope));
    }

    #[test]
    fn disappearance_requires_the_original_source_and_a_missing_request_at_or_after_the_positive_point() {
        let last = "2026-01-03T00:00:00Z";
        let wait = PageWaitRelation::Unqualified;
        let missing = PageWaitRequestState::Missing;
        assert!(missing.confirms_disappearance(wait, last, Some(last)));
        assert!(missing.confirms_disappearance(wait, last, Some("2026-01-03T00:00:01Z")));
        assert!(!missing.confirms_disappearance(wait, last, Some("2026-01-02T23:59:59Z")));
        assert!(!missing.confirms_disappearance(wait, last, Some("not a clock")));
        assert!(!missing.confirms_disappearance(wait, last, None));
        assert!(!missing.confirms_disappearance(PageWaitRelation::NoLongerObserved, last, Some(last)));
        assert!(!PageWaitRequestState::Changed.confirms_disappearance(wait, last, Some(last)));
        assert!(!PageWaitRequestState::Unverified.confirms_disappearance(wait, last, Some(last)));
    }
}
