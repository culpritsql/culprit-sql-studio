//! The provider brackets the declared process-list read on the same native session.
use super::*;
use culprit_clickhouse_knowledge::{
    evidence::{self, ActivityClocks, ClickhouseFact, CurrentRequestBinding, CurrentRequestWork},
    reads::ProcessRow,
};
use culprit_core::MeasurementScope;

const SOURCE: &str = reads::Activity::READ.source.name;

fn activity_row(row: CurrentRequestWork) -> ActivityObservation {
    let work = row.work;
    ActivityObservation {
        key: row.actor,
        statement_identity: Some(row.statement_identity),
        session_context: None,
        scope: ActivityScopeBasis::SessionDatabase,
        state: "running".into(),
        database: Some(row.database),
        blocking_status: ActivityBlockingStatus::Unknown,
        waiting_on_lock: None,
        idle: false,
        command: None,
        last_request_age_ms: None,
        open_transactions: None,
        transaction_age_ms: None,
        elapsed_ms: Some((work.elapsed_us.get() / 1000).to_string()),
        session_counters: ActivityCounters::default(),
        request_counters: Some(ActivityCounters {
            resources: Some(Box::new(RequestResourceCounters {
                elapsed_us: work.elapsed_us.into(),
                read_rows: work.read_rows.into(),
                read_bytes: work.read_bytes.into(),
                written_rows: work.written_rows.into(),
                written_bytes: work.written_bytes.into(),
                memory_bytes: work.memory_bytes.map(Into::into),
                cpu_us: work.cpu_us.map(Into::into),
            })),
            ..Default::default()
        }),
        wait: None,
        query_hash: None,
        client: None,
        statement: row.statement,
    }
}

struct Frame {
    context: NativeReadContext,
    epoch: Option<String>,
    clocks: ActivityClocks,
    rows: Vec<ProcessRow>,
    capped: bool,
}
pub(super) fn partition(identity: &Identity, epoch: Option<String>) -> SourcePartition {
    SourcePartition::InstanceLocal { member: Some(identity.node_identity().into()), epoch }
}

pub(super) fn observed_partition(before: &Identity, after: &Identity) -> Result<SourcePartition> {
    let declared = evidence::observed_partition(before, after)?;
    Ok(partition(before, declared.native_epoch().map(str::to_owned)))
}

pub(super) fn verifies_partition(identity: &Identity, original: &SourcePartition) -> Result<bool> {
    evidence::verifies_partition(identity, &original.clone().into())
}

impl Reader {
    pub(super) async fn activity_capture(
        &mut self,
        before: &Identity,
        request: &CollectionRequest,
    ) -> Result<FrozenObservation> {
        let focus = match &request.selection {
            CollectionSelection::Activity { focus: None } => None,
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::CurrentRequestWork,
                source: None,
                focus: Some(SnapshotSelectionFocus::Request(focus)),
                target: None,
                partition: None,
            } if CurrentRequestWorkProfile::ClickHouseProcess.accepts_focus(focus) => Some(focus.as_ref()),
            _ => return Err(CollectionStop::InvalidPage.error()),
        };
        let target = before.target(&self.host, self.port);
        if target.incarnation.is_none() || focus.is_some_and(|f| f.target.database() != Some(&target)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(original) = focus
            && !verifies_partition(before, &original.partition)?
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let limit =
            if focus.is_some() { 1 } else { reads::Activity::READ.row_limit.min(request.budget.max_snapshot_rows) };
        self.queries += 1;
        let mut rows: Vec<ProcessRow> = self
            .client
            .rows(
                reads::Activity::READ.statements[0],
                vec![
                    ("focused", u8::from(focus.is_some()).to_string()),
                    ("owner", focus.map_or("", |f| f.original.key.session.id.as_str()).into()),
                    (
                        "request",
                        focus.and_then(|f| f.original.key.request.as_ref()).map_or("", |r| r.id.as_str()).into(),
                    ),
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
        let frame = Frame { context, clocks, epoch, rows, capped };
        self.identity = Some(target);
        match focus {
            Some(original) => frame.focused(original),
            None => frame.activity(),
        }
    }
}
impl Frame {
    fn activity(&self) -> Result<FrozenObservation> {
        let records: Vec<_> = self
            .rows
            .iter()
            .filter_map(|row| row.activity(self.clocks.processes, &self.context.observed_until))
            .map(activity_row)
            .map(TelemetryRecord::from)
            .collect();
        let n = records.len() as u32;
        // The reader's native visibility can omit other users. A missing row cannot prove recovery.
        let mut coverage = StateSourceCoverage::observed(SOURCE.into(), n, false);
        if self.capped {
            coverage.stopped = Some(CollectionStop::RowLimit);
        }
        let snapshot = ActivitySnapshotDescription {
            epoch: self.epoch.clone(),
            database_writable: None,
            observed_from: self.context.observed_from.clone(),
            observed_until: self.context.observed_until.clone(),
            at: self.context.observed_until.clone(),
            scope: MeasurementScope::Node,
            population: ActivityPopulation::InitialQueriesInCurrentDatabase,
            native_rows: self.rows.len() as u32 + u32::from(self.capped),
            observations: n,
            coverage,
        };
        Ok(self.freeze(SourceObservation::plain_activity(snapshot), records))
    }
    fn focused(&self, focus: &ActivityRequestFocus) -> Result<FrozenObservation> {
        if self.capped || !focused_request_original_scope_matches(focus, &self.context) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let mut binding = FocusedRequestBinding::ParticipantMissing;
        let mut records = Vec::new();
        if let Some(row) = self.rows.first() {
            let (native_binding, point) =
                row.focused(&focus.original.key, self.clocks.processes, &self.context.observed_until)?;
            binding = match native_binding {
                CurrentRequestBinding::Matched => FocusedRequestBinding::Matched,
                CurrentRequestBinding::ParticipantChanged => FocusedRequestBinding::ParticipantChanged,
                CurrentRequestBinding::ParticipantMissing => FocusedRequestBinding::ParticipantMissing,
            };
            if let Some(point) = point {
                if point.statement_identity != focus.statement_identity {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let fact = ClickhouseFact::CurrentRequestWork(Box::new(point));
                records.push(TelemetryRecord::Operational(culprit_core::facts::clickhouse::capture_observation(
                    SOURCE, fact,
                )?));
            }
        }
        let count = records.len() as u32;
        let snapshot = StateSnapshotDescription {
            dataset: SnapshotDataset::CurrentRequestWork,
            observed_from: self.context.observed_from.clone(),
            observed_until: self.context.observed_until.clone(),
            records: count,
            sources: vec![StateSourceCoverage::observed(SOURCE.into(), count, true)],
        };
        let result = FocusedRequestResult {
            focus: Some(Box::new(focus.clone())),
            database_writable: None,
            binding,
            membership: if count == 0 {
                FocusedRequestMembership::NotObserved
            } else {
                FocusedRequestMembership::Observed
            },
        };
        Ok(self.freeze(
            SourceObservation::current_request_work(
                CurrentRequestWorkProfile::ClickHouseProcess,
                snapshot,
                Box::new(result),
            ),
            records,
        ))
    }
    fn freeze(&self, observation: SourceObservation, records: Vec<TelemetryRecord>) -> FrozenObservation {
        FrozenObservation {
            description: CollectionDescription {
                target: self.context.target.clone(),
                partition: self.context.partition.clone(),
                source: SOURCE.into(),
                continuity: SourceContinuity::Unverified,
                observation,
            },
            records,
        }
    }
}
