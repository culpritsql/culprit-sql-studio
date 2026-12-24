//! Affected requests and worker assignments are distinct. Neither identifies the SQL owning a blocking lock.
use super::{MssqlWorkerStarvationPoint, WorkerStarvationAnswer};
use crate::request_work::workers::{WorkerContributionKind, report::MAX_PRESENTED_WORKER_ACTORS};
use culprit_model::{
    ActivityKey, Result,
    derived_diagnosis::DerivedCausalRoleKind,
    i18n::{Message, ReportText},
    locate_error,
};
use culprit_protocol::{
    CollectionStop,
    activity::{ActivityLock, NativeSessionDetails, RequestPoint},
    derived_diagnosis::{
        CachedStatementEvidence, DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity,
        explanation::IncidentExplanation,
    },
};
use std::collections::{BTreeMap, BTreeSet};

impl WorkerStarvationAnswer {
    pub fn retained_explanation<N: NativeSessionDetails + Clone, L: ActivityLock, Cached: CachedStatementEvidence>(
        &self,
        point: &MssqlWorkerStarvationPoint<RequestPoint<N, L>>,
    ) -> Result<IncidentExplanation<DerivedIncidentQuery<N, Cached>>> {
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
        let member_id = self.worker_scope.telemetry_id()?;
        let identity = |request: &RequestPoint<N, L>, statement| DerivedQueryIdentity::SharedActivity {
            member_id: member_id.clone(),
            member_kind: self.worker_scope.kind,
            actor: request.key.clone(),
            statement,
            database: request.database.clone(),
        };
        let current = |request: &RequestPoint<N, L>| DerivedIncidentQuery {
            causal_role: None,
            identity: Some(identity(request, request.statement_identity.clone())),
            sql: request.statement.clone(),
            caller: DerivedCaller::from_qualified_request(request, &self.point),
            evidence: vec![self.point.clone()],
        };
        for key in self.evidence.affected_requests.iter().take(MAX_PRESENTED_WORKER_ACTORS) {
            incident.affected.push(current(request_for(key)?));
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
            incident.candidates.push(current(request));
            if assigned.contains(key)
                && request.waiting_on_lock != Some(true)
                && !self.evidence.affected_requests.contains(key)
            {
                incident.culprits.push(DerivedIncidentQuery::actor(
                    vec![self.point.clone()],
                    identity(request, None),
                    DerivedCausalRoleKind::AssignedWorkerContributor,
                    DerivedCaller::from_qualified_request(request, &self.point),
                )?);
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

    fn append_blocking_owners<N: Clone, L, Cached: CachedStatementEvidence>(
        &self,
        requests: &BTreeMap<&ActivityKey, &RequestPoint<N, L>>,
        incident: &mut IncidentExplanation<DerivedIncidentQuery<N, Cached>>,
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
            incident.culprits.push(DerivedIncidentQuery::actor(
                vec![self.point.clone()],
                DerivedQueryIdentity::NativeWaitOwner(owner.clone()),
                DerivedCausalRoleKind::NativeBlockingOwner,
                caller.and_then(|request| DerivedCaller::from_qualified_request(request, &self.point)),
            )?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
