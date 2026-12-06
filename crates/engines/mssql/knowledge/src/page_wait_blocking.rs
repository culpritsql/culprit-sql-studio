//! Select blocking contexts from a qualified original Activity frame.
use culprit_model::{MeasurementScope, NativeActivityIdentity, time::ObservationBounds};
use culprit_protocol::{CollectionTarget, SourcePartition};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// Leave space for the original, peak, latest, result, admission and owner receipts in one revision.
pub const MAX_PAGE_WAIT_BLOCKING_CONTEXTS: usize = 64;

/// A point for a parallel task needs a database and an identified native member and generation.
pub fn owns_task_population(target: &CollectionTarget, partition: &SourcePartition, scope: MeasurementScope) -> bool {
    scope == MeasurementScope::Database
        && target.database().is_some_and(|database| database.engine == crate::ID)
        && matches!(partition, SourcePartition::InstanceLocal { .. })
        && partition.is_qualified()
}

/// Native request identity is independent of whether the original short-lived page wait remains active.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, generic_id)]
pub enum PageWaitRequestState {
    SameStatement,
    Missing,
    Changed,
    Unverified,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, generic_id)]
pub enum PageWaitRelation {
    OriginalObserved,
    NoLongerObserved,
    Different,
    Unqualified,
}

impl PageWaitRequestState {
    /// Only a newer point from the same source can prove that the original participant disappeared.
    pub fn confirms_disappearance(
        self,
        wait: PageWaitRelation,
        last_positive_at: &str,
        matched_source_until: Option<&str>,
    ) -> bool {
        self == Self::Missing
            && wait == PageWaitRelation::Unqualified
            && matched_source_until.is_some_and(|until| ObservationBounds::new(last_positive_at, until).is_some())
    }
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

pub enum ReportedOwner {
    Session(NativeActivityIdentity),
    MissingGeneration,
    Unavailable,
}

#[derive(PartialEq, Eq)]
pub enum ContextIssue {
    WaitOwnerUnavailable,
    OwnerGenerationUnavailable,
    OwnerContextUnavailable,
    SelfReference,
    MultipleOwnerContexts,
    ContextsLimited,
}

pub struct BlockingContexts<Row> {
    pub rows: Vec<Row>,
    pub count: u32,
    pub issues: Vec<ContextIssue>,
}

pub fn select_contexts<Row>(
    waiter: &NativeActivityIdentity,
    owners: impl Iterator<Item = ReportedOwner>,
    mut session_rows: impl FnMut(&NativeActivityIdentity) -> Vec<Row>,
    is_request: impl Fn(&Row) -> bool,
) -> BlockingContexts<Row> {
    let mut contexts = BlockingContexts { rows: Vec::new(), count: 0, issues: Vec::new() };
    let mut sessions = BTreeSet::new();
    let mut owners = owners.peekable();
    if owners.peek().is_none() {
        contexts.issue(ContextIssue::WaitOwnerUnavailable);
    }
    for owner in owners {
        match owner {
            ReportedOwner::Session(session) => {
                sessions.insert(session);
            }
            ReportedOwner::MissingGeneration => contexts.issue(ContextIssue::OwnerGenerationUnavailable),
            ReportedOwner::Unavailable => contexts.issue(ContextIssue::WaitOwnerUnavailable),
        }
    }
    for session in sessions {
        if &session == waiter {
            contexts.issue(ContextIssue::SelfReference);
            continue;
        }
        let rows = session_rows(&session);
        if rows.is_empty() {
            contexts.issue(ContextIssue::OwnerContextUnavailable);
        }
        if rows.iter().filter(|row| is_request(row)).count() > 1 {
            contexts.issue(ContextIssue::MultipleOwnerContexts);
        }
        contexts.count += rows.len() as u32;
        if contexts.count as usize <= MAX_PAGE_WAIT_BLOCKING_CONTEXTS {
            contexts.rows.extend(rows);
        }
    }
    if contexts.count as usize > MAX_PAGE_WAIT_BLOCKING_CONTEXTS {
        contexts.rows.clear();
        contexts.issue(ContextIssue::ContextsLimited);
    }
    contexts
}

impl<Row> BlockingContexts<Row> {
    fn issue(&mut self, issue: ContextIssue) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
