//! Bracket the declared process-list read on the same native session.
use super::*;
use crate::{
    evidence::{self, ActivityClocks, CURRENT_REQUEST_WORK},
    reads::ProcessRow,
};
use culprit_model::{
    NativeIdentity, StatementMaintenance,
    identity::{ActivityKey, ActivityScopeBasis, FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_protocol::{
    NativeReadContext,
    activity::{ActivityPopulation, ActivitySnapshotDescription, RequestPoint},
    request_work::{FocusedRequestOutcome, FocusedRequestRead},
};

pub struct ActivityFocus {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub actor: ActivityKey,
    pub scope: ActivityScopeBasis,
    pub statement_identity: Option<NativeIdentity>,
    pub epoch: String,
}

pub struct ActivityFrame {
    context: NativeReadContext,
    epoch: Option<String>,
    clocks: ActivityClocks,
    rows: Vec<ProcessRow>,
    capped: bool,
}
pub(super) fn partition(identity: &Identity, epoch: Option<String>) -> SourcePartition {
    SourcePartition::InstanceLocal { member: Some(identity.node_identity()), epoch }
}

impl<S: Session> CaptureReader<S> {
    pub(super) async fn activity_capture(
        &mut self,
        before: &Identity,
        focus: Option<&ActivityFocus>,
        budget: &CollectionBudget,
    ) -> Result<ActivityFrame> {
        if let Some(original) = focus
            && (original.target.engine() != crate::ID
                || !original.statement_identity.as_ref().is_some_and(|statement| {
                    CURRENT_REQUEST_WORK.matches_identity(&original.actor, original.scope, statement)
                }))
        {
            return Err(CollectionStop::InvalidPage.error());
        }
        let target = before.target(&self.host, self.port);
        if target.incarnation.is_none() || focus.is_some_and(|f| f.target.database() != Some(&target)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(original) = focus
            && !evidence::verifies_partition(before, &original.partition)?
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let limit = if focus.is_some() { 1 } else { reads::Activity::READ.row_limit.min(budget.max_snapshot_rows) };
        self.charge_query()?;
        let mut rows: Vec<ProcessRow> = self
            .client
            .rows(
                reads::Activity::READ.statements[0],
                vec![
                    ("focused", u8::from(focus.is_some()).to_string()),
                    ("owner", focus.map_or("", |f| f.actor.session.id.as_str()).into()),
                    ("request", focus.and_then(|f| f.actor.request.as_ref()).map_or("", |r| r.id.as_str()).into()),
                    ("row_limit", (limit + 1).to_string()),
                ],
            )
            .await?;
        if rows.iter().any(|row| !row.matches_owner(before)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let after = self.owner().await?;
        if after.target(&self.host, self.port) != target {
            return Err(CollectionStop::SourceChanged.error());
        }
        let clocks = ActivityClocks::read(before, &after)?;
        let epoch = clocks.server_witness(focus.map(|f| f.epoch.as_str()));
        let partition = partition(before, epoch.clone());
        let context = NativeReadContext {
            target: target.clone().into(),
            partition,
            database_writable: None,
            observed_from: instant(before.clock()?),
            observed_until: instant(after.clock()?),
        };
        let capped = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        Ok(ActivityFrame { context, clocks, epoch, rows, capped })
    }
}

impl ActivityFrame {
    pub fn context(&self) -> &NativeReadContext {
        &self.context
    }

    pub fn activity<Session, Lock>(self) -> culprit_protocol::activity::ActivityFrame<RequestPoint<Session, Lock>> {
        let rows: Vec<_> = self
            .rows
            .iter()
            .filter_map(|row| {
                let work = row.activity(self.clocks.processes, &self.context.observed_until)?;
                let mut request: RequestPoint<Session, Lock> = work.into_activity_row();
                request.statement_maintenance =
                    row.maintenance().map(|kind| StatementMaintenance::Maintenance { kind });
                Some(request)
            })
            .collect();
        let observations = rows.len() as u32;
        // The native reader can omit other users. Absence cannot establish recovery.
        let mut coverage = StateSourceCoverage::observed(CURRENT_REQUEST_WORK.source().into(), observations, false)
            .with_server_start(self.clocks.server_started_at());
        if self.capped {
            coverage.stopped = Some(CollectionStop::RowLimit);
        }
        let snapshot = ActivitySnapshotDescription {
            epoch: self.epoch,
            database_writable: self.context.database_writable,
            observed_from: self.context.observed_from.clone(),
            observed_until: self.context.observed_until.clone(),
            at: self.context.observed_until.clone(),
            scope: culprit_model::MeasurementScope::Node,
            population: ActivityPopulation::InitialQueriesInCurrentDatabase,
            native_rows: self.rows.len() as u32 + u32::from(self.capped),
            counted: Default::default(),
            observations,
            coverage,
        };
        culprit_protocol::activity::ActivityFrame { context: self.context, snapshot, rows }
    }

    pub fn focused(self, actor: &ActivityKey, statement: &NativeIdentity) -> Result<FocusedRequestRead<CapturedFact>> {
        if self.capped {
            return Err(CollectionStop::SourceChanged.error());
        }
        let (binding, sample) = match self.rows.first() {
            Some(row) => row.focused(actor, self.clocks.processes, &self.context.observed_until)?,
            None => (FocusedRequestBinding::ParticipantMissing, None),
        };
        let sample = sample
            .map(|point| {
                if &point.statement_identity != statement {
                    return Err(CollectionStop::SourceChanged.error());
                }
                CapturedFact::new(CURRENT_REQUEST_WORK.source(), ClickhouseFact::CurrentRequestWork(Box::new(point)))
            })
            .transpose()?;
        let membership =
            if sample.is_some() { FocusedRequestMembership::Observed } else { FocusedRequestMembership::NotObserved };
        Ok(FocusedRequestRead {
            context: self.context,
            coverage: StateSourceCoverage::observed(
                CURRENT_REQUEST_WORK.source().into(),
                u32::from(sample.is_some()),
                true,
            ),
            outcome: FocusedRequestOutcome { binding, membership },
            observations: sample.into_iter().collect(),
        })
    }
}
