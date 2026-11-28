//! Activity and its follow-up share one bounded process-list projection and one lifetime proof.
use super::*;
use culprit_core::MeasurementScope;
use serde::Deserialize;
mod witness;
use witness::Clocks;

const SOURCE: &str = "system.processes";
const SQL: &str = include_str!("../sql/current_work.sql");

pub(super) fn recipe(purpose: RecipePurpose) -> RecipeDescriptor {
    let (id, selector, rows) = match purpose {
        RecipePurpose::Baseline => {
            ("clickhouse.activity", RecipeSelector::Collection(TelemetryCollection::Activity), MAX_ROWS_PER_SOURCE)
        }
        RecipePurpose::Investigation => ("clickhouse.current-request-work", RecipeSelector::CurrentRequestWork, 1),
    };
    let mut recipe = RecipeDescriptor {
        id: id.into(),
        version: 1,
        purpose,
        selector,
        subjects: vec![RecipeSubject::Database],
        budget: CollectionBudget {
            max_queries: IDENTITY_READS + 1,
            max_snapshot_rows: rows,
            ..CollectionBudget::default()
        },
        admission: RecipeAdmission::Unqualified,
    };
    recipe.admission = RecipeAdmission::BuiltinSafety(Box::new(crate::safety::policy(&recipe)));
    recipe
}

#[derive(Deserialize)]
struct Process {
    node: String,
    user: String,
    query_id: String,
    database: String,
    elapsed_us: i64,
    read_rows: u64,
    read_bytes: u64,
    written_rows: u64,
    written_bytes: u64,
    memory_bytes: Option<u64>,
    cpu_us: Option<u64>,
}
impl Process {
    fn counters(&self) -> RequestResourceCounters {
        RequestResourceCounters {
            elapsed_us: self.elapsed_us.to_string(),
            read_rows: self.read_rows.to_string(),
            read_bytes: self.read_bytes.to_string(),
            written_rows: self.written_rows.to_string(),
            written_bytes: self.written_bytes.to_string(),
            memory_bytes: self.memory_bytes.map(|v| v.to_string()),
            cpu_us: self.cpu_us.map(|v| v.to_string()),
        }
    }
    fn activity(&self, clocks: &Clocks) -> Option<ActivityObservation> {
        let witness = clocks.processes.original_witness(self.elapsed_us)?;
        let key = clickhouse_running_actor(&self.user, &self.query_id, &witness).ok()?;
        let statement_identity = Some(clickhouse_running_statement(&key)?);
        Some(ActivityObservation {
            key,
            statement_identity,
            session_context: None,
            scope: ActivityScopeBasis::SessionDatabase,
            state: "running".into(),
            database: Some(self.database.clone()),
            blocking_status: ActivityBlockingStatus::Unknown,
            waiting_on_lock: None,
            idle: false,
            command: None,
            last_request_age_ms: None,
            open_transactions: None,
            transaction_age_ms: None,
            elapsed_ms: Some((self.elapsed_us / 1000).to_string()),
            session_counters: ActivityCounters::default(),
            request_counters: Some(ActivityCounters {
                resources: Some(Box::new(self.counters())),
                ..Default::default()
            }),
            wait: None,
            query_hash: None,
            client: None,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        })
    }
}

struct Frame {
    context: NativeReadContext,
    epoch: Option<String>,
    clocks: Clocks,
    rows: Vec<Process>,
    capped: bool,
}
pub(super) fn partition(identity: &Identity, epoch: Option<String>) -> SourcePartition {
    SourcePartition::InstanceLocal { member: Some(identity.node_identity()), epoch }
}

pub(super) fn observed_partition(before: &Identity, after: &Identity) -> Result<SourcePartition> {
    Ok(partition(before, Clocks::read(before, after)?.server_witness(None)))
}

pub(super) fn verifies_partition(identity: &Identity, original: &SourcePartition) -> Result<bool> {
    let clocks = Clocks::read(identity, identity)?;
    let epoch = original.native_epoch().and_then(|epoch| clocks.server_witness(Some(epoch)));
    Ok(&partition(identity, epoch) == original)
}
impl Reader {
    pub(super) async fn activity_capture(
        &mut self,
        before: &Identity,
        request: &CollectionRequest,
    ) -> Result<FrozenObservation> {
        let focus = match &request.selection {
            CollectionSelection::Activity => None,
            CollectionSelection::CurrentRequestWork { focus }
                if CurrentRequestWorkProfile::ClickHouseProcess.accepts_focus(focus) =>
            {
                Some(focus.as_ref())
            }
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
        let limit = if focus.is_some() { 1 } else { MAX_ROWS_PER_SOURCE.min(request.budget.max_snapshot_rows) };
        self.queries += 1;
        let mut rows: Vec<Process> = self
            .client
            .rows(
                SQL,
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
        if rows.iter().any(|r| r.node != before.node || r.database != before.database) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let after = self.owner().await?;
        if after.target(&self.host, self.port) != target {
            return Err(CollectionStop::SourceChanged.error());
        }
        let clocks = Clocks::read(before, &after)?;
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
        let records: Vec<_> =
            self.rows.iter().filter_map(|r| r.activity(&self.clocks)).map(TelemetryRecord::from).collect();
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
        Ok(self.freeze(SourceObservation::Activity(snapshot), records))
    }
    fn focused(&self, focus: &ActivityRequestFocus) -> Result<FrozenObservation> {
        if self.capped || !focused_request_original_scope_matches(focus, &self.context) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let request = focus.original.key.request.as_ref().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        let mut binding = FocusedRequestBinding::ParticipantMissing;
        let mut records = Vec::new();
        if let Some(row) = self.rows.first() {
            if row.user != focus.original.key.session.id || row.query_id != request.id {
                return Err(CollectionStop::SourceChanged.error());
            }
            binding = self.clocks.processes.binding(row.elapsed_us, &request.generation)?;
            if binding == FocusedRequestBinding::Matched {
                let point = CurrentRequestWorkObservation {
                    observed_at: self.context.observed_until.clone(),
                    actor: focus.original.key.clone(),
                    database: row.database.clone(),
                    scope: ActivityScopeBasis::SessionDatabase,
                    statement_identity: focus.statement_identity.clone(),
                    statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                    native: CurrentRequestWorkNative::ClickHouse {
                        work: Box::new(row.counters()),
                        interval: self.clocks.processes,
                    },
                };
                records.push(TelemetryRecord::Operational(OperationalObservation {
                    source: SOURCE.into(),
                    key: point.key()?,
                    fact: OperationalFact::CurrentRequestWork(Box::new(point)),
                }));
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
            SourceObservation::CurrentRequestWork {
                profile: CurrentRequestWorkProfile::ClickHouseProcess,
                snapshot,
                result: Box::new(result),
            },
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
