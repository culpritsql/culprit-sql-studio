//! Affected requests and worker assignments are distinct. Neither identifies the SQL owning a blocking lock.
use super::{MssqlWorkerStarvationPoint, WorkerStarvationAnswer};
use crate::request_work::workers::{WorkerContributionKind, report::MAX_PRESENTED_WORKER_ACTORS};
use culprit_model::{
    ActivityKey, Result,
    i18n::{Message, ReportText},
    locate_error,
};
use culprit_protocol::{
    ActivityWaitOwner, CollectionStop,
    activity::{ActivityLock, NativeSessionDetails, RequestPoint},
    derived_diagnosis::explanation::IncidentExplanation,
};
use std::collections::{BTreeMap, BTreeSet};

pub enum WorkerParticipant<'a, Request> {
    Current(&'a Request),
    Assigned(&'a Request),
    Blocking { owner: &'a ActivityWaitOwner, caller: Option<&'a Request> },
}

type WorkerIncident<'a, N, L> = IncidentExplanation<WorkerParticipant<'a, RequestPoint<N, L>>>;

impl WorkerStarvationAnswer {
    pub fn retained_explanation<'a, N: NativeSessionDetails, L: ActivityLock>(
        &'a self,
        point: &'a MssqlWorkerStarvationPoint<RequestPoint<N, L>>,
    ) -> Result<WorkerIncident<'a, N, L>> {
        // Recreate every assignment and owner from this point before selecting presentation detail.
        let report = self.explain(point)?;
        let mut incident = IncidentExplanation::from_messages(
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
        let request_for =
            |key| requests.get(key).copied().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()));
        for key in self.evidence.affected_requests.iter().take(MAX_PRESENTED_WORKER_ACTORS) {
            incident.affected.push(WorkerParticipant::Current(request_for(key)?));
        }
        let assigned = self.assigned_on_queued_schedulers();
        let mut selected = BTreeSet::new();
        for key in self
            .evidence
            .contributions
            .iter()
            .map(|row| &row.request)
            .filter(|key| selected.insert(*key))
            .take(MAX_PRESENTED_WORKER_ACTORS)
        {
            let request = request_for(key)?;
            incident.candidates.push(WorkerParticipant::Current(request));
            if assigned.contains(key)
                && request.waiting_on_lock != Some(true)
                && !self.evidence.affected_requests.contains(key)
            {
                incident.culprits.push(WorkerParticipant::Assigned(request));
            }
        }
        self.append_blocking_owners(&requests, &mut incident)?;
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

    fn append_blocking_owners<'a, N, L>(
        &'a self,
        requests: &BTreeMap<&ActivityKey, &'a RequestPoint<N, L>>,
        incident: &mut WorkerIncident<'a, N, L>,
    ) -> Result<()> {
        let mut owners = BTreeSet::new();
        for owner in self
            .evidence
            .blocking
            .iter()
            .map(|edge| &edge.owner)
            .filter(|owner| owners.insert(*owner))
            .take(MAX_PRESENTED_WORKER_ACTORS)
        {
            let session = owner.session().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
            let mut matching = requests.values().copied().filter(|request| request.key.session == session);
            let caller = matching.next().filter(|_| matching.next().is_none());
            incident.culprits.push(WorkerParticipant::Blocking { owner, caller });
        }
        Ok(())
    }
}
