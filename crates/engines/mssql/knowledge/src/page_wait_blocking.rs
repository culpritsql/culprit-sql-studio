//! Select blocking contexts from a qualified original Activity frame.
use crate::request_work::page_waits::report::{
    PageWaitActivityReference, PageWaitBlockingBasis, PageWaitBlockingContext, PageWaitBlockingParticipation,
};
use culprit_model::{ActivityKey, MeasurementScope, Result, error_detail::CollectionStop};
use culprit_mssql_portable::reports::page_waits::PageWaitBlockingIssue as Issue;
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitOwner, CollectionTarget, SourcePartition,
    activity::{ActivityFrameEvidence, ActivityLock, NativeSessionDetails, RequestPoint},
};
use std::collections::BTreeSet;

/// Leave space for the original, peak, latest, result, admission and owner receipts in one revision.
pub const MAX_PAGE_WAIT_BLOCKING_CONTEXTS: usize = 64;

/// A point for a parallel task needs a database and an identified native member and generation.
pub fn owns_task_population(target: &CollectionTarget, partition: &SourcePartition, scope: MeasurementScope) -> bool {
    scope == MeasurementScope::Database
        && target.database().is_some_and(|database| database.engine == crate::ID)
        && matches!(partition, SourcePartition::InstanceLocal { .. })
        && partition.is_qualified()
}

/// Positive owner evidence survives a partial read. Resolving a parallel task
/// to the coordinator's current wait would attribute a different resource.
pub fn participation<N: NativeSessionDetails, L: ActivityLock, Source>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    waiter: &ActivityKey,
    parallel_task: bool,
) -> Result<PageWaitBlockingParticipation> {
    let Some(parent) = frame.index().by_key().get(waiter) else {
        if frame.read_complete() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let mut unavailable = PageWaitBlockingParticipation::unavailable();
        unavailable.issues.push(Issue::ReadIncomplete);
        return Ok(unavailable);
    };
    let mut participation = PageWaitBlockingParticipation {
        basis: Some(PageWaitBlockingBasis {
            source: frame.source_name().to_owned(),
            context: frame.context().clone(),
            native_epoch: frame.native().epoch.clone(),
            observed_at: frame.native().at.clone(),
            source_state: frame.native().coverage.state,
            read_complete: frame.read_complete(),
            waiter: reference(frame, parent),
        }),
        reported_owners: vec![],
        contexts: vec![],
        context_count: 0,
        issues: vec![],
    };
    if !frame.read_complete() {
        participation.issues.push(Issue::ReadIncomplete);
    }
    if !frame.native().coverage.complete_scope {
        participation.issues.push(Issue::NativePopulationPartial);
    }
    if parallel_task {
        participation.issues.push(Issue::ParallelTaskUnresolved);
        return Ok(participation);
    }
    participation.reported_owners = parent.wait.as_ref().map(|wait| wait.owners.clone()).unwrap_or_default();
    if !frame.context().has_qualified_local_owner() || frame.native().epoch.is_none() {
        participation.issues.push(Issue::NativeScopeUnqualified);
    } else if parent.blocking_status != ActivityBlockingStatus::Known || participation.reported_owners.is_empty() {
        participation.issues.push(Issue::WaitOwnerUnavailable);
    } else {
        add_contexts(frame, &mut participation, waiter);
    }
    Ok(participation)
}

fn reference<N: NativeSessionDetails, L: ActivityLock, Source>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    row: &RequestPoint<N, L>,
) -> PageWaitActivityReference {
    PageWaitActivityReference {
        activity: row.key.clone(),
        statement: row.statement_identity.clone(),
        evidence: frame.references().get(&row.key).copied().cloned(),
    }
}

fn add_contexts<N: NativeSessionDetails, L: ActivityLock, Source>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    participation: &mut PageWaitBlockingParticipation,
    waiter: &ActivityKey,
) {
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
        if frame.session_generation_is_disqualified(&session) {
            issue(Issue::OwnerGenerationUnavailable);
            continue;
        }
        let Some(rows) = frame.index().by_session().get(&session) else {
            issue(Issue::OwnerContextUnavailable);
            continue;
        };
        if rows.iter().filter(|row| row.key.request.is_some()).count() > 1 {
            issue(Issue::MultipleOwnerContexts);
        }
        participation.context_count += rows.len() as u32;
        if participation.context_count as usize <= MAX_PAGE_WAIT_BLOCKING_CONTEXTS {
            participation.contexts.extend(rows.iter().map(|row| PageWaitBlockingContext {
                reference: reference(frame, row),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        activity::MssqlActivityPoint,
        request_work::page_waits::{PageWaitRelation, PageWaitRequestState, RequestPageEvidence},
        test_support::{
            activity::{ActivitySource, frame, idle, receipts, session},
            page_waits::writer,
        },
    };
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

    /// Session 42 waits for a lock of session 55, in a read of both that came from this partition.
    fn blocked(partition: SourcePartition, change: fn(&mut MssqlActivityPoint)) -> PageWaitBlockingParticipation {
        let (focus, mut context, _) = writer();
        context.partition = partition;
        let mut waiter = focus.waiter.participant.original;
        let owner = session("55");
        waiter.wait.as_mut().unwrap().owners =
            vec![ActivityWaitOwner::Session { id: owner.id, generation: Some(owner.generation) }];
        change(&mut waiter);
        let rows = [waiter, idle("55", "tx-55")];
        let mut source = ActivitySource::read(&context, &context.observed_from, rows.len());
        source.snapshot.epoch = Some("native-epoch".into());
        let receipts = receipts(&source, &rows);
        let participation = participation(&frame(&source, &rows, &receipts, true), &rows[0].key, false).unwrap();
        assert_eq!(participation.reported_owners, rows[0].wait.as_ref().unwrap().owners);
        participation
    }

    /// Without the process that supplied the rows, session 55 may be any session with that number.
    #[test]
    fn the_session_that_blocks_a_page_is_named_only_in_a_read_whose_server_is_known() {
        let local = writer().1.partition;
        let named = blocked(local.clone(), |_| {});
        assert!(named.issues.is_empty(), "{:?}", named.issues);
        let [context] = named.contexts.as_slice() else { panic!("{:?}", named.contexts) };
        assert_eq!(context.reference.activity.session, session("55"));

        let route = blocked(SourcePartition::Target, |_| {});
        assert_eq!((route.contexts.len(), route.issues), (0, vec![Issue::NativeScopeUnqualified]));
        let unknown = blocked(local.clone(), |waiter| waiter.blocking_status = ActivityBlockingStatus::Unknown);
        assert_eq!((unknown.contexts.len(), unknown.issues), (0, vec![Issue::WaitOwnerUnavailable]));
        let nobody = blocked(local, |waiter| waiter.wait.as_mut().unwrap().owners.clear());
        assert_eq!((nobody.contexts.len(), nobody.issues), (0, vec![Issue::WaitOwnerUnavailable]));
    }
}
