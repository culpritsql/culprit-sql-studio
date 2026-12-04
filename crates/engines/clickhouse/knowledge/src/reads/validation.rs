use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use culprit_model::{
    ActivityKey, DatabaseIdentity, DatabaseLocation, EngineId, EngineOwners, Result, Roster, SharedResourceKind,
    ids::valid_evidence_key, plan::DefinitionPayload,
};
use culprit_protocol::{
    CapturedRead, CollectionDescriptionFields, CollectionStop, CollectionTarget, EngineTypes, ObservationFrame,
    SourcePartition,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{
    Activity, ColumnRow, DeclaredRead, Identity, LiveProcessRow, Read, TableRow, Target, TimelineRow, invalid_response,
};
use crate::evidence::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ReadScope {
    Database,
    Node,
    RecordedRequest { focus: Box<ClickHouseInvestigation> },
    ProcessList { request: Option<Box<ActivityKey>> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
#[serde(rename_all = "kebab-case")]
pub enum ClickHouseDataset {
    Activity,
    Operational,
    CurrentRequestWork,
}

/// Both the scan and the collector can use this native observation as their settled health row.
pub struct Operational;
impl EngineTypes for Operational {
    type Row = ClickHouseObservation;
    type Scope = ReadScope;
    type Target = ReadScope;
    type Dataset = ClickHouseDataset;
}

pub trait NativeRow: EngineOwners<EngineId> {
    fn fits(&self, description: &CollectionDescriptionFields<ReadScope>) -> bool;
}

pub struct CheckedCapture<'a, D: EngineTypes> {
    read: &'a CapturedRead<D>,
}

impl<'a, D: EngineTypes> CheckedCapture<'a, D> {
    pub fn read(&self) -> &'a CapturedRead<D> {
        self.read
    }
}

fn invalid_page() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

/// Validate the native claim as well as protocol framing, before giving the read to a meaning evaluator.
/// The host supplies the exact target and partition established by the original, settled session.
pub fn check_capture<'a, D>(
    read: &'a CapturedRead<D>,
    target: &CollectionTarget,
    partition: &SourcePartition,
    roster: &Roster,
) -> Result<CheckedCapture<'a, D>>
where
    D: DeclaredRead,
    D::Row: NativeRow,
{
    let declaration = &D::READ;
    check_description(&read.description, target, partition)?;
    if !declaration.matches_scope(&read.description.scope)
        || read.description.source.as_str() != declaration.source.name
        || read.rows.len() > declaration.row_limit as usize
        || read
            .rows
            .iter()
            .any(|sample| sample.source.as_str() != declaration.source.name || !sample.row.fits(&read.description))
    {
        return Err(invalid_page());
    }
    let (_, _, coverage) = clock(&read.description).ok_or_else(invalid_page)?;
    if !matches!(coverage, [item] if item.source == declaration.source.name && item.records <= declaration.row_limit) {
        return Err(invalid_page());
    }
    read.admit_in(roster)?;
    Ok(CheckedCapture { read })
}

fn check_description(description: &Description, target: &CollectionTarget, partition: &SourcePartition) -> Result<()> {
    if target.engine() != culprit_clickhouse_portable::ID
        || target != &description.target
        || partition != &description.partition
        || !valid_scope(description)
    {
        return Err(invalid_page());
    }
    Ok(())
}

pub fn check_operational_header(description: &Description) -> Result<()> {
    check_description(description, &description.target, &description.partition)?;
    let source = match &description.scope {
        ReadScope::Node => CLICKHOUSE_NODE_SOURCE,
        ReadScope::Database | ReadScope::RecordedRequest { .. } => CLICKHOUSE_OPERATIONAL_SOURCE,
        ReadScope::ProcessList { .. } => return Err(invalid_page()),
    };
    let (_, _, coverage) = clock(description).ok_or_else(invalid_page)?;
    if description.source.as_str() != source
        || coverage.iter().any(|item| {
            !super::READS.iter().any(|read| {
                read.source.name == item.source
                    && item.records <= read.row_limit
                    && operational_accepts(read, &description.scope)
            })
        })
    {
        return Err(invalid_page());
    }
    Ok(())
}

pub fn check_operational<'a>(
    read: &'a CapturedRead<Operational>,
    target: &CollectionTarget,
    partition: &SourcePartition,
    roster: &Roster,
) -> Result<CheckedCapture<'a, Operational>> {
    let description = &read.description;
    check_description(description, target, partition)?;
    read.validate()?;
    check_operational_header(description)?;
    let mut keys = BTreeSet::new();
    if read.rows.iter().any(|sample| {
        !super::READS
            .iter()
            .any(|read| read.source.name == sample.row.source_name() && operational_accepts(read, &description.scope))
            || !sample.row.fits(description)
            || sample.source.as_str() != sample.row.source_name()
            || !matches_native_key(sample, &mut keys)
    }) {
        return Err(invalid_page());
    }
    // Resource distributions and population totals from different windows cannot be joined into a workload.
    check_populations(read.rows.iter().filter_map(|sample| match &sample.row {
        ClickHouseObservation::QueryFamily(family) => Some(family),
        _ => None,
    }))?;
    read.admit_in(roster)?;
    Ok(CheckedCapture { read })
}

fn matches_native_key(
    sample: &culprit_protocol::Sample<ClickHouseObservation>,
    keys: &mut BTreeSet<culprit_model::NativeIdentity>,
) -> bool {
    let identity = sample.row.identity();
    identity_key(&identity).is_ok_and(|key| key == sample.key) && keys.insert(identity)
}

impl Read {
    fn matches_scope(&self, scope: &ReadScope) -> bool {
        matches!(
            (self.target, scope),
            (Target::Database | Target::DatabaseOrNode, ReadScope::Database)
                | (Target::Node | Target::DatabaseOrNode, ReadScope::Node)
                | (Target::RecordedRequest, ReadScope::RecordedRequest { .. })
                | (Target::ProcessList, ReadScope::ProcessList { .. })
        )
    }
}

fn operational_accepts(read: &Read, scope: &ReadScope) -> bool {
    use super::Use;
    match scope {
        ReadScope::Database => {
            matches!(read.usage, Use::Operational(_) | Use::OperationalAndNode(_) | Use::QueryFamilies)
        }
        ReadScope::Node => matches!(read.usage, Use::NodeHealth | Use::OperationalAndNode(_)),
        ReadScope::RecordedRequest { .. } => matches!(read.usage, Use::Recorded),
        ReadScope::ProcessList { .. } => false,
    }
}

type Description = CollectionDescriptionFields<ReadScope>;

fn clock(description: &Description) -> Option<(&str, &str, &[culprit_model::StateSourceCoverage])> {
    match &description.observation {
        ObservationFrame::Snapshot { observed_from, observed_until, sources, .. } => {
            Some((observed_from.as_str(), observed_until.as_str(), sources))
        }
        ObservationFrame::History { .. } => None,
    }
}

fn server_node(target: &DatabaseIdentity) -> Option<&str> {
    let DatabaseLocation::Server { instance: Some(node), .. } = &target.location else {
        return None;
    };
    valid_evidence_key(node).then_some(node)
}

fn valid_scope(description: &Description) -> bool {
    match (&description.scope, &description.target, &description.partition) {
        (ReadScope::Database, CollectionTarget::Database(target), SourcePartition::Target) => {
            server_node(target).is_some()
        }
        (ReadScope::RecordedRequest { focus }, CollectionTarget::Database(target), SourcePartition::Target) => {
            focus.is_valid() && &focus.target == target
        }
        (
            ReadScope::Node,
            CollectionTarget::Shared(node),
            SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) },
        ) => {
            node == member
                && node.kind == SharedResourceKind::Node
                && node.native.qualifiers.get("node").is_some_and(|node| valid_evidence_key(node))
        }
        (
            ReadScope::ProcessList { request },
            CollectionTarget::Database(target),
            SourcePartition::InstanceLocal { member: Some(member), epoch },
        ) => {
            request.as_ref().is_none_or(|actor| actor.is_valid() && epoch.is_some())
                && member.kind == SharedResourceKind::Node
                && server_node(target)
                    .is_some_and(|node| member.native.qualifiers.get("node").is_some_and(|member| member == node))
        }
        _ => false,
    }
}

impl NativeRow for ClickHouseObservation {
    fn fits(&self, description: &Description) -> bool {
        let Some((from, until, _)) = clock(description) else { return false };
        if !self.is_valid() {
            return false;
        }
        let id = self.identity();
        if let (ReadScope::Node, CollectionTarget::Shared(owner)) = (&description.scope, &description.target) {
            return id.qualifiers.get("node") == owner.native.qualifiers.get("node")
                && match self {
                    Self::WorkerPoolWindow(row) => row.fits_capture(from),
                    Self::NodePressure(row) => row.fits_capture(from),
                    Self::NodeMinute(row) => minute_precedes(row.minute, from),
                    _ => false,
                };
        }
        let CollectionTarget::Database(target) = &description.target else { return false };
        if id.qualifiers.get("node").map(String::as_str) != server_node(target)
            || id.qualifiers.get("database") != Some(&target.database)
        {
            return false;
        }
        match (&description.scope, self) {
            (ReadScope::RecordedRequest { focus }, Self::Execution(row)) => focus.request == row.focus,
            (ReadScope::RecordedRequest { focus }, Self::PlanComparison(row)) => {
                focus.request == row.recent && focus.earlier_request.as_ref() == Some(&row.earlier)
            }
            (ReadScope::RecordedRequest { focus }, Self::PartRetention(row)) => {
                focus.table.as_ref() == Some(&row.table)
                    && row.observed_us >= focus.request.ended_us
                    && instant_in_bounds(row.observed_us, from, until)
            }
            (ReadScope::RecordedRequest { focus }, Self::PartEvent(row)) => {
                focus.table.as_ref() == Some(&row.table)
                    && (focus.request.ended_us.saturating_sub(CLICKHOUSE_PART_CONTEXT_US)..=focus.request.ended_us)
                        .contains(&row.occurred_us)
            }
            (ReadScope::RecordedRequest { focus }, Self::QuerySample(row)) => {
                focus.request.query_id == row.query_id
                    && (focus.request.started_us..=focus.request.ended_us).contains(&row.sampled_us)
            }
            (ReadScope::Database, Self::ExecutionPressure(row)) => {
                DateTime::parse_from_rfc3339(from).is_ok_and(|clock| {
                    let upper = clock.timestamp_micros();
                    let lower = upper.saturating_sub(CLICKHOUSE_PRESSURE_WINDOW_MINUTES * 60_000_000);
                    (lower..upper).contains(&row.request.ended_us)
                })
            }
            (ReadScope::Database, Self::DistributedRegression(row)) => {
                DateTime::parse_from_rfc3339(from).is_ok_and(|clock| clock.timestamp_micros() == row.until_us)
            }
            (ReadScope::Database, Self::QueryFamily(row)) => row.until == from,
            (ReadScope::Database, Self::NodeMinute(row)) => minute_precedes(row.minute, from),
            (ReadScope::Database, Self::ActivityMinute(row)) => minute_precedes(row.minute, from),
            (ReadScope::Database, Self::PartsMinute(row)) => minute_precedes(row.minute, from),
            (ReadScope::Database, Self::DiskSpace(row)) => instant_in_bounds(row.observed_us, from, until),
            (
                ReadScope::Database,
                Self::Parts(_)
                | Self::Merge(_)
                | Self::Mutation(_)
                | Self::Replica(_)
                | Self::ReplicationTask(_)
                | Self::DistributedQueue(_)
                | Self::AsyncInsert(_)
                | Self::Failure(_)
                | Self::WorkerExecution(_)
                | Self::ViewEvent(_),
            ) => true,
            _ => false,
        }
    }
}

fn minute_precedes(minute: i64, from: &str) -> bool {
    crate::evidence::minute_precedes_capture(minute, from)
}

fn instant_in_bounds(micros: i64, from: &str, until: &str) -> bool {
    culprit_model::ObservationBounds::new(from, until)
        .zip(DateTime::<Utc>::from_timestamp_micros(micros))
        .is_some_and(|(bounds, at)| bounds.contains(&at.to_rfc3339()))
}

fn check_populations<'a>(families: impl Iterator<Item = &'a ClickHouseQueryFamily>) -> Result<()> {
    let mut totals: Option<(&str, &str, &ClickHousePopulation)> = None;
    let mut seen = BTreeSet::new();
    for family in families {
        let population = (family.from.as_str(), family.until.as_str(), &family.population);
        if *totals.get_or_insert(population) != population || !seen.insert(family.family.as_str()) {
            return Err(invalid_page());
        }
    }
    Ok(())
}

impl NativeRow for CurrentRequestWork {
    fn fits(&self, description: &Description) -> bool {
        let (ReadScope::ProcessList { request }, CollectionTarget::Database(target)) =
            (&description.scope, &description.target)
        else {
            return false;
        };
        let Some((_, until, _)) = clock(description) else { return false };
        self.is_valid()
            && self.database == target.database
            && self.observed_at == until
            && request.as_deref().is_none_or(|actor| &self.actor == actor)
    }
}

macro_rules! observation_rows {
    ($($row:ident => $variant:ident),+ $(,)?) => {$(
        impl NativeRow for $row {
            fn fits(&self, description: &Description) -> bool {
                ClickHouseObservation::$variant(self.clone()).fits(description)
            }
        }
        impl From<$row> for ClickHouseObservation {
            fn from(row: $row) -> Self {
                Self::$variant(row)
            }
        }
    )+};
}

observation_rows! {
    ClickHouseNodeMinute => NodeMinute,
    ClickHouseWorkerPoolWindow => WorkerPoolWindow,
    ClickHouseActivityMinute => ActivityMinute,
    ClickHouseDiskSpace => DiskSpace,
    ClickHousePartsMinute => PartsMinute,
    ClickHouseViewEvent => ViewEvent,
    ClickHouseWorkerExecution => WorkerExecution,
    ClickHouseDistributedRegression => DistributedRegression,
    ClickHouseExecutionPressure => ExecutionPressure,
    ClickHouseFailure => Failure,
    ClickHouseParts => Parts,
    ClickHouseMerge => Merge,
    ClickHouseMutation => Mutation,
    ClickHouseReplica => Replica,
    ClickHouseReplicationTask => ReplicationTask,
    ClickHouseDistributedQueue => DistributedQueue,
    ClickHouseAsyncInsert => AsyncInsert,
    ClickHouseExecution => Execution,
    ClickHouseQuerySample => QuerySample,
    ClickHousePartEvent => PartEvent,
    ClickHousePartRetention => PartRetention,
    ClickHousePlanComparison => PlanComparison,
    ClickHouseQueryFamily => QueryFamily,
}

fn matches_database(description: &Description, node: &str, database: Option<&str>) -> bool {
    description.target.database().is_some_and(|target| {
        server_node(target) == Some(node) && database.is_none_or(|database| database == target.database.as_str())
    })
}

impl NativeRow for TableRow {
    fn fits(&self, description: &Description) -> bool {
        matches_database(description, &self.node, Some(&self.database))
    }
}
impl NativeRow for ColumnRow {
    fn fits(&self, description: &Description) -> bool {
        matches_database(description, &self.node, Some(&self.database))
    }
}
impl NativeRow for TimelineRow {
    fn fits(&self, description: &Description) -> bool {
        self.executions > 0 && matches_database(description, &self.node, None)
    }
}
impl NativeRow for LiveProcessRow {
    fn fits(&self, description: &Description) -> bool {
        matches_database(description, &self.node, Some(&self.current_database))
    }
}

/// The scan path has no retained receipt yet. Check the same native result and scope before coverage is published.
pub fn finish_health<R>(
    declaration: &Read,
    rows: Vec<R>,
    owner: &Identity,
    limit: u32,
) -> Result<(Vec<ClickHouseObservation>, bool)>
where
    R: Into<ClickHouseObservation>,
{
    let mut observations: Vec<_> = rows.into_iter().map(Into::into).collect();
    if observations.iter().any(|point| {
        let key = point.identity();
        point.source_name() != declaration.source.name
            || !point.is_valid()
            || key.qualifiers.get("node") != Some(&owner.node)
            || key.qualifiers.get("database") != Some(&owner.database)
    }) {
        return Err(invalid_response());
    }
    let max = limit.min(declaration.row_limit) as usize;
    let complete = observations.len() <= max;
    observations.truncate(max);
    Ok((observations, complete))
}

/// An owned, validated workload projection can carry its native distributions beside the portable queries.
pub fn finish_workload(
    rows: Vec<super::FamilyRow>,
    owner: &Identity,
    window: &super::Window,
    top_queries: u32,
    requested_minutes: u32,
) -> Result<CapturedWorkload> {
    if rows.iter().any(|row| row.node != owner.node) {
        return Err(invalid_response());
    }
    let population = rows.first().map(super::FamilyRow::population).unwrap_or_default();
    let mut queries = Vec::new();
    let mut resources = BTreeMap::new();
    for row in rows.into_iter().take(top_queries as usize) {
        let mut family = row.fact(
            owner,
            window,
            DefinitionPayload::Unavailable { reason: culprit_model::plan::PayloadUnavailable::NotCollected },
        )?;
        let statement = family.statement(row.sample_sql);
        if let Some(distribution) = family.resources.take() {
            resources.insert(family.family, *distribution);
        }
        queries.push(statement);
    }
    Ok(CapturedWorkload {
        workload: population.workload(
            super::instant(window.start),
            super::instant(window.end),
            f64::from(requested_minutes) / 60.0,
            queries,
        ),
        resources,
    })
}

impl CheckedCapture<'_, Activity> {
    /// Activity visibility is incomplete even when the process list fit the row limit.
    pub fn is_focused(&self) -> bool {
        matches!(&self.read.description.scope, ReadScope::ProcessList { request: Some(_) })
    }
}
