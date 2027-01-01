//! Bracket the declared process-list read on the same native session.
use super::*;
use crate::{
    evidence::{self, ActivityClocks, CURRENT_REQUEST_WORK, Unnamed},
    reads::{PROCESS_POLICY_SQL, current_work::ProcessRow, recipes::rights},
};
use culprit_model::{
    NativeIdentity, SourceFailure, StatementMaintenance,
    coverage::{SourcePart, WhyPartial},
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
    pub epoch: Option<String>,
}

pub struct ActivityFrame {
    context: NativeReadContext,
    epoch: Option<String>,
    clocks: ActivityClocks,
    rows: Vec<ProcessRow>,
    capped: bool,
    /// Why nobody can say that the poll has the requests of every login. `None` if it has them.
    hidden: Option<Hidden>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Hidden {
    /// A row policy hides requests from this login.
    ByPolicy,
    /// The server didn't say whether one does.
    NotKnown,
}

#[derive(serde::Deserialize)]
struct ProcessPlan {
    explain: String,
}

impl Hidden {
    /// `plan` is the answer to [`PROCESS_POLICY_SQL`]. A policy that hides nothing leaves no filter in it.
    fn in_plan(plan: &str) -> Option<Self> {
        let Ok(parsed) = culprit_clickhouse_portable::plan::parse(plan) else { return Some(Self::NotKnown) };
        parsed.plan.nodes().iter().any(|node| node.op == "Filter").then_some(Self::ByPolicy)
    }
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
        self.effort.charge()?;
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
        // One request that a poll has shown is visible.
        let hidden = if focus.is_none() { self.hidden_processes().await? } else { None };
        let after = self.owner().await?;
        if after.target(&self.host, self.port) != target {
            return Err(CollectionStop::SourceChanged.error());
        }
        let clocks = ActivityClocks::read(before, &after)?;
        let epoch = match focus {
            None => clocks.server_witness(),
            Some(asked) => asked.epoch.clone().filter(|original| clocks.is_still(original)),
        };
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
        Ok(ActivityFrame { context, clocks, epoch, rows, capped, hidden })
    }

    async fn hidden_processes(&mut self) -> Result<Option<Hidden>> {
        self.effort.charge()?;
        match self.client.rows::<ProcessPlan>(PROCESS_POLICY_SQL, vec![]).await {
            Ok(rows) => Ok(match rows.as_slice() {
                [row] => Hidden::in_plan(&row.explain),
                _ => Some(Hidden::NotKnown),
            }),
            // Whatever reason the server had, the poll has its rows. It only can't say that these are all. A stop of
            // the collector itself has a detail.
            Err(error) if self.client.shutdown() == SourceShutdown::Quiescent && error.detail.is_none() => {
                Ok(Some(Hidden::NotKnown))
            }
            Err(error) => Err(error),
        }
    }
}

impl ActivityFrame {
    pub fn context(&self) -> &NativeReadContext {
        &self.context
    }

    /// The requests that a later poll can find again. One of the last seconds isn't among them yet. A busy server always has
    /// some of those, and nobody misses them.
    pub fn activity<Session, Lock>(self) -> culprit_protocol::activity::ActivityFrame<RequestPoint<Session, Lock>> {
        let (mut rows, mut unusable) = (Vec::new(), 0);
        for row in &self.rows {
            match row.activity(self.clocks.processes, &self.context.observed_until) {
                Ok(work) => {
                    let mut request: RequestPoint<Session, Lock> = work.into_activity_row();
                    request.statement_maintenance =
                        row.maintenance().map(|kind| StatementMaintenance::Maintenance { kind });
                    rows.push(request);
                }
                Err(Unnamed::JustBegun) => {}
                Err(Unnamed::Unusable) => unusable += 1,
            }
        }
        let observations = rows.len() as u32;
        // Only a poll that has the requests of every login can show that one of them has ended, and only on a server that
        // can be told from the one before a restart. One that doesn't name its run can't be in its first half minute.
        let part = if self.capped {
            Some(SourcePart::FirstRows { of: None })
        } else if self.epoch.is_none() {
            Some(SourcePart::Because(WhyPartial::UnknownServer))
        } else {
            (unusable > 0).then_some(SourcePart::Because(WhyPartial::NotUnderstood))
        };
        let not_known = self.hidden == Some(Hidden::NotKnown);
        let hidden = (self.hidden == Some(Hidden::ByPolicy)).then(|| SourceFailure::missing(rights::EVERY_PROCESS));
        let source = CURRENT_REQUEST_WORK.source().into();
        let coverage = StateSourceCoverage::collected(source, observations)
            .with_part(part)
            .with_server_start(self.clocks.server_started_at())
            .with_unproven_right(not_known.then(|| rights::EVERY_PROCESS[0].right))
            .with_failure(hidden);
        let snapshot = ActivitySnapshotDescription {
            epoch: self.epoch,
            database_writable: self.context.database_writable,
            observed_from: self.context.observed_from.clone(),
            observed_until: self.context.observed_until.clone(),
            at: self.context.observed_until.clone(),
            scope: culprit_model::MeasurementScope::Node,
            population: ActivityPopulation::InitialQueriesInCurrentDatabase,
            native_rows: observations + unusable + u32::from(self.capped),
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
            coverage: StateSourceCoverage::collected(CURRENT_REQUEST_WORK.source().into(), u32::from(sample.is_some())),
            outcome: FocusedRequestOutcome { binding, membership },
            observations: sample.into_iter().collect(),
        })
    }
}
