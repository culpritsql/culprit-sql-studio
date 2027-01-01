use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use culprit_model::{
    ActivityKey, DatabaseIdentity, DatabaseLocation, OwnerVisitor, Result, Roster, SharedResourceKind,
    ids::valid_evidence_key,
};
use culprit_protocol::{
    CapturedRead, CollectionDescriptionFields, CollectionStop, CollectionTarget, EngineTypes, ObservationFrame,
    ObservedSample, SourcePartition,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{
    RecipeKind, SavedRead, SystemRow,
    declaration::{self, RowTime},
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

impl ClickHouseInvestigation {
    /// A recorded query belongs to its original database incarnation and coordinator.
    pub fn matches_target(&self, target: &CollectionTarget) -> bool {
        self.is_valid() && target.database() == Some(&self.target)
    }

    pub fn matches_capture(&self, source: &str, target: &CollectionTarget, partition: &SourcePartition) -> bool {
        source == OperationalSource::Database.name()
            && matches!(partition, SourcePartition::Target)
            && self.matches_target(target)
    }
}

impl ReadScope {
    /// Validate the stored source discriminator against the native type carried by the host.
    pub fn bind_operational(
        target: &CollectionTarget,
        source: &str,
        focus: Option<&ClickHouseInvestigation>,
    ) -> Result<Self> {
        let scope = match (target, focus) {
            (CollectionTarget::Shared(_), None) => Self::Node,
            (CollectionTarget::Database(_), None) => Self::Database,
            (CollectionTarget::Database(_), Some(focus)) if focus.matches_target(target) => {
                Self::RecordedRequest { focus: Box::new(focus.clone()) }
            }
            _ => return Err(invalid_page()),
        };
        if scope.operational_source().map(OperationalSource::name) != Some(source) {
            return Err(invalid_page());
        }
        Ok(scope)
    }

    fn operational_source(&self) -> Option<OperationalSource> {
        match self {
            Self::Node => Some(OperationalSource::Node),
            Self::Database | Self::RecordedRequest { .. } => Some(OperationalSource::Database),
            Self::ProcessList { .. } => None,
        }
    }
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

impl Operational {
    /// Restore the original acquisition clock, retaining each row's own native timestamps.
    /// The caller still qualifies the complete read against its independently authenticated owner.
    pub fn bind_snapshot<'a>(
        description: CollectionDescriptionFields<ReadScope>,
        observations: impl IntoIterator<Item = (ObservedSample<'a>, Option<&'a ClickHouseObservation>)>,
        read_complete: bool,
    ) -> Result<CapturedRead<Self>> {
        description.validate()?;
        check_operational_header(&description)?;
        let ObservationFrame::Snapshot { observed_until, records, .. } = &description.observation else {
            return Err(invalid_page());
        };
        let mut rows = Vec::new();
        for (sample, point) in observations {
            if rows.len() >= *records as usize || !sample.is_plain_at(culprit_model::MeasurementScope::Server) {
                return Err(invalid_page());
            }
            let point = point.ok_or_else(invalid_page)?;
            rows.push(sample.bind(observed_until.clone(), point.clone()).map_err(|_| invalid_page())?);
        }
        Ok(CapturedRead::<Self> { description, rows, read_complete })
    }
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
    let source = description.scope.operational_source().ok_or_else(invalid_page)?;
    let (_, _, coverage) = clock(description).ok_or_else(invalid_page)?;
    if description.source.as_str() != source.name()
        || coverage.iter().any(|item| {
            !reads_of(&description.scope)
                .any(|saved| saved.read.source.name == item.source && item.records <= saved.read.row_limit)
        })
    {
        return Err(invalid_page());
    }
    Ok(())
}

/// One point tied to the declared operational read, population, bounds and native identity.
pub struct QualifiedOperationalPoint<'a> {
    point: &'a ClickHouseObservation,
}

impl<'a> QualifiedOperationalPoint<'a> {
    pub fn bind(
        description: &Description,
        point: Option<&'a ClickHouseObservation>,
        source: &str,
        key: &str,
    ) -> Result<Self> {
        check_operational_header(description)?;
        let point = point.ok_or_else(invalid_page)?;
        operational_row_matches(description, point, source, key).then_some(Self { point }).ok_or_else(invalid_page)
    }

    pub fn point(&self) -> &'a ClickHouseObservation {
        self.point
    }
}

pub fn check_operational<'a>(
    read: &'a CapturedRead<Operational>,
    target: &CollectionTarget,
    partition: &SourcePartition,
    roster: &Roster,
) -> Result<CheckedCapture<'a, Operational>> {
    qualify_operational(read, target, partition)?;
    roster.require(&target.engine())?;
    Ok(CheckedCapture { read })
}

/// Check the exact native read, including relationships across rows, without a roster.
pub fn qualify_operational(
    read: &CapturedRead<Operational>,
    target: &CollectionTarget,
    partition: &SourcePartition,
) -> Result<()> {
    let description = &read.description;
    check_description(description, target, partition)?;
    read.validate()?;
    check_operational_header(description)?;
    let mut keys = BTreeSet::new();
    if read.rows.iter().any(|sample| {
        !operational_row_matches(description, &sample.row, sample.source.as_str(), &sample.key)
            || !keys.insert(sample.row.identity())
    }) {
        return Err(invalid_page());
    }
    // Resource distributions and population totals from different windows cannot be joined into a workload.
    check_populations(read.rows.iter().filter_map(|sample| match &sample.row {
        ClickHouseObservation::QueryFamily(family) => Some(family),
        _ => None,
    }))?;
    let owner = target.engine();
    // The projected read must still carry only this source's claims. Check them before roster membership.
    OwnerVisitor::collect(read)
        .map_err(|_| culprit_model::locate_error!(invalid_page()))?
        .admit(|id| if id == &owner { Ok(()) } else { Err(culprit_model::locate_error!(invalid_page())) }, invalid_page)
}

/// Match a native row to an already checked operational header and its original key.
pub fn operational_row_matches(
    description: &Description,
    row: &ClickHouseObservation,
    source: &str,
    key: &str,
) -> bool {
    row.source_name() == source
        && operational_point_fits(description, row)
        && identity_key(&row.identity()).is_ok_and(|expected| expected == key)
}

/// Whether one of the reads behind this description can return the row.
pub fn operational_point_fits(description: &Description, row: &ClickHouseObservation) -> bool {
    reads_of(&description.scope).any(|saved| saved.read.source.name == row.source_name()) && row.row().fits(description)
}

/// The reads that a capture of this kind can have sent, also if one of them has lost its approval since. A coverage receipt
/// and a row from it must name one of them.
pub(super) fn reads_of(scope: &ReadScope) -> impl Iterator<Item = &'static SavedRead> + use<> {
    let kind = match scope {
        ReadScope::Database => Some(RecipeKind::Operational),
        ReadScope::Node => Some(RecipeKind::NodeHealth),
        ReadScope::RecordedRequest { .. } => Some(RecipeKind::RecordedExecution),
        ReadScope::ProcessList { .. } => None,
    };
    kind.into_iter().flat_map(RecipeKind::declared)
}

pub type Description = CollectionDescriptionFields<ReadScope>;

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
        (ReadScope::RecordedRequest { focus }, target, SourcePartition::Target) => focus.matches_target(target),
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

/// Whether the capture with this description can have the row: it's whole, about the same server, database or execution,
/// and from the right time.
pub(super) fn fits<Row: SystemRow>(row: &Row, description: &Description) -> bool {
    let Some((from, until, _)) = clock(description) else { return false };
    if !declaration::is_valid(row) {
        return false;
    }
    let id = row.identity();
    let is_own = match (&description.scope, &description.target) {
        (ReadScope::Node, CollectionTarget::Shared(owner)) => {
            id.qualifiers.get("node") == owner.native.qualifiers.get("node")
        }
        (ReadScope::Node, _) => false,
        (_, CollectionTarget::Database(target)) => {
            id.qualifiers.get("node").map(String::as_str) == server_node(target)
                && id.qualifiers.get("database") == Some(&target.database)
        }
        _ => false,
    };
    is_own
        && match (&description.scope, Row::TIME) {
            (ReadScope::Database, RowTime::AtTheCapture) => true,
            (ReadScope::Database | ReadScope::Node, RowTime::Minute(minute)) => {
                crate::evidence::minute_precedes_capture(minute(row), from)
            }
            (ReadScope::Database, RowTime::Within(clock)) => instant_in_bounds(clock(row), from, until),
            (ReadScope::Database, RowTime::Before(is_before)) => is_before(row, from),
            (ReadScope::Node, RowTime::OfTheNode(is_of_the_node)) => is_of_the_node(row, from, until),
            (ReadScope::RecordedRequest { focus }, RowTime::OfTheExecution(is_about)) => {
                is_about(row, focus, from, until)
            }
            _ => false,
        }
}

pub(super) fn instant_in_bounds(micros: i64, from: &str, until: &str) -> bool {
    culprit_model::ObservationBounds::new(from, until)
        .zip(DateTime::<Utc>::from_timestamp_micros(micros))
        .is_some_and(|(bounds, at)| bounds.contains(&at.to_rfc3339()))
}

fn check_populations<'a>(families: impl Iterator<Item = &'a ClickHouseQueryFamily>) -> Result<()> {
    let mut totals: Option<(&str, &str, &ClickHousePopulation)> = None;
    let mut seen = BTreeSet::new();
    for family in families {
        let population = (family.from.as_str(), family.until.as_str(), &family.population);
        let has_parts = family.parts.len() == family.population.parts.len();
        if !has_parts || *totals.get_or_insert(population) != population || !seen.insert(family.family.as_str()) {
            return Err(invalid_page());
        }
    }
    Ok(())
}
