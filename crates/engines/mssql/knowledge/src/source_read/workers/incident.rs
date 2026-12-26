//! Affected requests and worker assignments are distinct. Neither identifies the SQL owning a blocking lock.
use super::{MssqlWorkerStarvationPoint, WorkerStarvationAnswer};
use crate::request_work::workers::{WorkerContributionKind, WorkerHolder, report::MAX_PRESENTED_WORKER_ACTORS};
use culprit_model::{
    ActivityKey, Result,
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role, DerivedWaitBasis},
    i18n::{Message, ReportText},
    locate_error,
};
use culprit_protocol::{
    ActivityWaitOwner, CollectionStop,
    activity::{ActivityLock, NativeSessionDetails, RequestPoint},
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{
            DerivedActor, DerivedHolding, DerivedParticipant, DerivedParticipants, DerivedStatementSupport,
            DerivedWaitBlocker, DerivedWaitEdge, DerivedWhen,
        },
    },
};
use std::collections::{BTreeMap, BTreeSet};

impl WorkerStarvationAnswer {
    pub fn retained_explanation<N: NativeSessionDetails, L: ActivityLock>(
        &self,
        point: &MssqlWorkerStarvationPoint<RequestPoint<N, L>>,
    ) -> Result<IncidentExplanation> {
        // Recreate every assignment and owner from this point before selecting presentation detail.
        let report = self.explain(point)?;
        let mut incident = IncidentExplanation::from_messages(
            DerivedClaimKind::Observed,
            Message::paragraph(
                std::iter::once(report.summary).chain(report.mechanisms).map(ReportText::into_message).collect(),
            ),
            report.investigation.into_message(),
            report.verify.into_message(),
        );
        incident.add_limits(report.limitations);
        let requests = point
            .requests
            .iter()
            .filter(|row| row.is_qualified())
            .map(|row| (&row.observation.key, &row.observation))
            .collect::<BTreeMap<_, _>>();
        let pool =
            Pool { answer: self, requests, at: &point.observed_at, member_id: self.worker_scope.telemetry_id()? };
        pool.list(&mut incident.participants)?;
        Ok(incident)
    }

    fn assigned_on_queued_schedulers(&self) -> BTreeSet<&ActivityKey> {
        // An assignment must coincide with a queued scheduler. A separate task on the
        // same request can prove it, even if an earlier task lacked scheduler context.
        self.evidence
            .contributions
            .iter()
            .filter(|row| {
                row.queue_scheduler_id.is_some()
                    && matches!(
                        row.kind,
                        WorkerContributionKind::AssignedParallelWorkers
                            | WorkerContributionKind::PreemptiveAssignedWorkers
                    )
            })
            .map(|row| &row.request)
            .collect()
    }
}

/// The server's workers at one moment, and the requests that had them or waited for one.
struct Pool<'a, N, L> {
    answer: &'a WorkerStarvationAnswer,
    requests: BTreeMap<&'a ActivityKey, &'a RequestPoint<N, L>>,
    at: &'a str,
    member_id: String,
}

impl<N: NativeSessionDetails, L: ActivityLock> Pool<'_, N, L> {
    fn list(&self, taken: &mut DerivedParticipants) -> Result<()> {
        let evidence = &self.answer.evidence;
        for key in evidence.affected_requests.iter().take(MAX_PRESENTED_WORKER_ACTORS) {
            taken.add(self.seen(self.request(key)?, Role::Affected))?;
        }
        let assigned = self.answer.assigned_on_queued_schedulers();
        let mut selected = BTreeSet::new();
        let contributions = evidence.contributions.iter().map(|row| &row.request);
        for key in contributions.filter(|key| selected.insert(*key)).take(MAX_PRESENTED_WORKER_ACTORS) {
            let request = self.request(key)?;
            let has_workers = assigned.contains(key)
                && request.waiting_on_lock != Some(true)
                && !evidence.affected_requests.contains(key);
            taken.add(if has_workers {
                self.seen(request, Role::Contributor)
                    .holding(DerivedHolding::NotMeasured)
                    .supported(&DerivedStatementSupport::HeldScarceResource)
            } else {
                self.seen(request, Role::Context)
            })?;
        }
        self.list_lock_owners(taken)
    }

    fn request(&self, key: &ActivityKey) -> Result<&RequestPoint<N, L>> {
        self.requests.get(key).copied().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    fn seen(&self, request: &RequestPoint<N, L>, role: Role) -> DerivedParticipant {
        let receipt = self.answer.point.clone();
        let mut participant = DerivedParticipant::from_activity(request, [role], self.at, None, receipt);
        participant.actor = Some(DerivedActor::Shared {
            member_id: self.member_id.clone(),
            member_kind: self.answer.worker_scope.kind,
            key: request.key.clone(),
        });
        participant
    }

    /// Requests that have workers and wait for a lock keep them from the others. So whoever has the lock keeps them too.
    fn list_lock_owners(&self, taken: &mut DerivedParticipants) -> Result<()> {
        let blocking = &self.answer.evidence.blocking;
        let mut owners = BTreeMap::new();
        // Whoever the answer names is listed, however many others have locks too.
        let named = match self.answer.evidence.holder() {
            Some(WorkerHolder::Blocker { owner, .. }) => Some(owner),
            _ => None,
        };
        for owner in named.into_iter().chain(blocking.iter().map(|edge| &edge.owner)) {
            if owners.len() < MAX_PRESENTED_WORKER_ACTORS && !owners.contains_key(owner) {
                owners.insert(owner, taken.add(self.lock_owner(owner)?)?);
            }
        }
        let mut pairs = BTreeSet::new();
        for edge in blocking.iter().filter(|edge| pairs.insert((&edge.affected, &edge.owner))) {
            let Some(id) = owners.get(&edge.owner) else {
                taken.omitted_edges = taken.omitted_edges.saturating_add(1);
                continue;
            };
            let is_waiter =
                |entry: &&DerivedParticipant| entry.actor.as_ref().and_then(DerivedActor::key) == Some(&edge.affected);
            let waiter = match taken.entries.iter().find(is_waiter) {
                Some(waiter) => waiter.id().to_owned(),
                None => taken.add(self.seen(self.request(&edge.affected)?, Role::Context))?,
            };
            if waiter != *id {
                taken.connect(self.waits_for(waiter, id.clone(), self.request(&edge.affected)?))?;
            }
        }
        Ok(())
    }

    /// With several requests in the session, nothing says which of them has the lock.
    fn lock_owner(&self, owner: &ActivityWaitOwner) -> Result<DerivedParticipant> {
        let session = owner.session().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        let mut matching = self.requests.values().filter(|request| request.key.session == session);
        if let (Some(only), None) = (matching.next(), matching.next()) {
            return Ok(self.seen(only, Role::Holder));
        }
        let party = Some(DerivedActor::WaitOwner(owner.clone()));
        let named = DerivedParticipant::new(party, DerivedWhen::look(self.at), [Role::Holder]);
        Ok(named.reported_by(None, self.answer.point.clone()))
    }

    fn waits_for(&self, waiter: String, owner: String, request: &RequestPoint<N, L>) -> DerivedWaitEdge {
        let wait = request.wait.as_ref();
        DerivedWaitEdge {
            waiter,
            blocker: DerivedWaitBlocker::Participant { id: owner },
            observed_at: self.at.into(),
            wait_type: wait.and_then(|wait| wait.native_type.clone()),
            mode: None,
            held_mode: None,
            resource: None,
            object: None,
            object_kind: None,
            being_changed: None,
            index: None,
            elapsed_ms: wait.and_then(|wait| wait.elapsed_ms),
            basis: DerivedWaitBasis::EngineReported,
            evidence: vec![self.answer.point.clone()],
        }
    }
}

#[cfg(test)]
mod tests;
