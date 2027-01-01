//! MySQL Group Replication configuration, member evidence and view-scoped counters.
use crate::{
    invalid,
    operations::{GroupCounter, GroupKind},
    reads::{
        Availability, AvailabilityRule, Flavor, NativeEvidenceRow, ReadRow, ServerFeatures, Shared, Texts, row_text,
    },
};
use culprit_model::Counter;
use culprit_model::{
    Error, ErrorCode, MeasurementScope, Result, ids::valid_evidence_key as valid_key, plan::digest,
    time::ObservationBounds,
};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::operations::{
    GROUP_MEMBERS_SOURCE as MYSQL_GROUP_MEMBERS_SOURCE, GROUP_STATISTICS_SOURCE as MYSQL_GROUP_STATISTICS_SOURCE,
};
pub use crate::reads::GROUP_REPLICATION_SOURCE as MYSQL_GROUP_REPLICATION_SOURCE;
pub const MYSQL_GROUP_MAX_MEMBERS: usize = 128;

pub const CONTEXT_SQL: &str = "SELECT @@GLOBAL.server_uuid AS server_uuid,
        (SELECT PLUGIN_STATUS FROM information_schema.PLUGINS WHERE PLUGIN_NAME='group_replication') AS plugin_status,
        (SELECT VARIABLE_VALUE FROM performance_schema.global_variables WHERE VARIABLE_NAME='group_replication_group_name') AS group_id,
        DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at";

/// Whether the product has it at all. Most of these servers are in no group.
pub fn supported(flavor: Flavor, version: &str) -> bool {
    AvailabilityRule::GroupReplication.available(ServerFeatures { flavor, version, performance_schema: false })
        == Availability::Available
}

pub fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::message!("provider.mysql.group_replication.unsupported"))
}

fn uuid(value: &str) -> Result<String> {
    Ok(crate::instance::resource(Flavor::Mysql, value)?.native.id)
}

/// What the server's configuration says. Which columns its tables have is a question of its own.
pub fn decode_metadata(row: &impl NativeEvidenceRow) -> Result<MysqlGroupReplicationMetadata> {
    let group_id =
        row.native_text("group_id")?.filter(|value| !value.is_empty()).map(|value| uuid(&value)).transpose()?;
    let metadata = MysqlGroupReplicationMetadata {
        observed_at: row_text(row, "observed_at")?,
        group_id,
        plugin_status: row.native_text("plugin_status")?,
        members_layout: false,
        statistics_layout: false,
    };
    if !metadata.is_valid() {
        return Err(invalid());
    }
    Ok(metadata)
}

pub fn decode_point(
    kind: GroupKind,
    row: &impl NativeEvidenceRow,
    group_id_expected: Option<&str>,
    observer_expected: &str,
) -> Result<MysqlGroupReplicationPoint> {
    let group_id = uuid(&row_text(row, "group_id")?)?;
    let observer = uuid(&row_text(row, "observer_id")?)?;
    // A server that hasn't joined since its start lists only itself, and without an ID.
    let member_id = row.native_text("member_id")?.filter(|id| !id.is_empty());
    let member_id = member_id.map_or_else(|| Ok(observer.clone()), |id| uuid(&id))?;
    let channel = row_text(row, "channel")?;
    let observed_at = row_text(row, "observed_at")?;
    let count =
        |counter: GroupCounter| -> Result<Option<Counter>> { Ok(row.unsigned(counter.alias())?.map(Counter::new)) };
    let point = match kind {
        GroupKind::Members => MysqlGroupReplicationPoint::Member(Box::new(MysqlGroupMember {
            group_id,
            member_id,
            channel,
            observed_at,
            address: row.native_text("member_address")?,
            state: row_text(row, "member_state")?,
            role: row.native_text("member_role")?.filter(|value| !value.is_empty()),
            version: row.native_text("member_version")?.filter(|value| !value.is_empty()),
        })),
        GroupKind::Statistics => MysqlGroupReplicationPoint::Statistics(Box::new(MysqlGroupStatistics {
            group_id,
            member_id,
            channel,
            observed_at,
            view_id: row.native_text("view_id")?.filter(|value| !value.is_empty()),
            certification_queue: count(GroupCounter::CertificationQueue)?,
            checked: count(GroupCounter::Checked)?,
            conflicts: count(GroupCounter::Conflicts)?,
            rows_validating: count(GroupCounter::RowsValidating)?,
            applier_queue: count(GroupCounter::ApplierQueue)?,
            remote_applied: count(GroupCounter::RemoteApplied)?,
            local_proposed: count(GroupCounter::LocalProposed)?,
            local_rollback: count(GroupCounter::LocalRollback)?,
        })),
    };
    let group = group_id_expected.ok_or_else(|| CollectionStop::SourceChanged.error())?;
    let row = GroupRow { observer, point };
    row.validate_for(group, observer_expected)?;
    Ok(row.point)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlGroupReplicationMetadata {
    pub observed_at: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub group_id: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub plugin_status: Option<String>,
    pub members_layout: bool,
    pub statistics_layout: bool,
}
impl MysqlGroupReplicationMetadata {
    pub fn is_valid(&self) -> bool {
        clock(&self.observed_at)
            && self.group_id.as_deref().is_none_or(valid_key)
            && self.plugin_status.as_deref().is_none_or(valid_key)
    }
    pub fn same_configuration(&self, other: &Self) -> bool {
        let Self { observed_at: _, group_id, plugin_status, members_layout, statistics_layout } = self;
        group_id == &other.group_id
            && plugin_status == &other.plugin_status
            && members_layout == &other.members_layout
            && statistics_layout == &other.statistics_layout
    }
    /// Whether its configuration puts the server into a group. It may still have left it, or not have joined yet.
    pub fn names_a_group(&self) -> bool {
        self.has_the_plugin() && self.group_id.is_some()
    }
    pub fn has_the_plugin(&self) -> bool {
        self.plugin_status.as_deref() == Some("ACTIVE")
    }
    pub fn available(&self, source: &str) -> bool {
        self.names_a_group()
            && match source {
                MYSQL_GROUP_MEMBERS_SOURCE => self.members_layout,
                MYSQL_GROUP_STATISTICS_SOURCE => self.statistics_layout,
                _ => false,
            }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlGroupMember {
    pub group_id: String,
    pub member_id: String,
    /// The host and the port that it listens on for clients, as in `db3:3306`.
    #[serde(deserialize_with = "Option::deserialize")]
    pub address: Option<String>,
    pub channel: String,
    pub observed_at: String,
    pub state: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub role: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub version: Option<String>,
}

impl MysqlGroupMember {
    pub fn name(&self) -> GroupMemberName {
        GroupMemberName { id: self.member_id.clone(), address: self.address.clone() }
    }
}

/// Which member of a group. The ID is made with the data directory, so nobody can tell from it which server that is. The
/// address is how the servers name it in their logs.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct GroupMemberName {
    pub id: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub address: Option<String>,
}

impl GroupMemberName {
    /// What a person reads.
    pub fn shown(&self) -> &str {
        self.address.as_deref().unwrap_or(&self.id)
    }

    pub fn is_valid(&self) -> bool {
        valid_key(&self.id) && self.address.as_deref().is_none_or(valid_key)
    }
}

pub fn describes_population(records: u32, sources: &[culprit_model::StateSourceCoverage]) -> bool {
    records <= (MYSQL_GROUP_MAX_MEMBERS * 2) as u32
        && sources.len() == 2
        && sources.iter().all(|row| {
            matches!(row.source.as_str(), MYSQL_GROUP_MEMBERS_SOURCE | MYSQL_GROUP_STATISTICS_SOURCE)
                && row.records <= MYSQL_GROUP_MAX_MEMBERS as u32
        })
        && sources[0].source != sources[1].source
}

impl MysqlGroupReplicationMetadata {
    pub fn admits_context(
        &self,
        context: &culprit_protocol::NativeReadContext,
        sources: &[culprit_model::StateSourceCoverage],
    ) -> bool {
        use culprit_model::SourceState;
        use culprit_protocol::{CollectionTarget, SourcePartition};

        self.is_valid()
            && context.has_qualified_local_owner()
            && matches!((&context.target, &context.partition),
                (CollectionTarget::Shared(resource), SourcePartition::InstanceLocal { member: Some(member), .. })
                    if resource == member && crate::instance::identifies(crate::reads::Flavor::Mysql, member))
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
            && sources.iter().all(|row| {
                (row.records == 0 && !matches!(row.state, SourceState::Collected | SourceState::Empty))
                    || self.available(&row.source)
            })
    }
}

/// Exact native integers. Queues/rows-validating are gauges; the other totals have unknown reset history.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlGroupStatistics {
    pub group_id: String,
    pub member_id: String,
    pub channel: String,
    pub observed_at: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub view_id: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub certification_queue: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub checked: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub conflicts: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub rows_validating: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub applier_queue: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub remote_applied: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub local_proposed: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub local_rollback: Option<Counter>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MysqlGroupReplicationPoint {
    Member(Box<MysqlGroupMember>),
    Statistics(Box<MysqlGroupStatistics>),
}
impl MysqlGroupReplicationPoint {
    pub fn source(&self) -> &'static str {
        match self {
            Self::Member(_) => MYSQL_GROUP_MEMBERS_SOURCE,
            Self::Statistics(_) => MYSQL_GROUP_STATISTICS_SOURCE,
        }
    }
    pub fn group_id(&self) -> &str {
        match self {
            Self::Member(row) => &row.group_id,
            Self::Statistics(row) => &row.group_id,
        }
    }
    pub fn member_id(&self) -> &str {
        match self {
            Self::Member(row) => &row.member_id,
            Self::Statistics(row) => &row.member_id,
        }
    }
    pub fn channel(&self) -> &str {
        match self {
            Self::Member(row) => &row.channel,
            Self::Statistics(row) => &row.channel,
        }
    }
    pub fn observed_at(&self) -> &str {
        match self {
            Self::Member(row) => &row.observed_at,
            Self::Statistics(row) => &row.observed_at,
        }
    }
    pub fn fits_capture(&self, metadata: &MysqlGroupReplicationMetadata, from: &str, until: &str) -> bool {
        self.is_valid()
            && metadata.available(self.source())
            && metadata.group_id.as_deref() == Some(self.group_id())
            && ObservationBounds::new(from, until).is_some_and(|bounds| bounds.contains(self.observed_at()))
    }
}

impl ReadRow for MysqlGroupReplicationPoint {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;

    fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        mysql_group_point_key(self.source(), self.group_id(), self.channel(), self.member_id())
    }

    fn is_valid(&self) -> bool {
        valid_key(self.group_id())
            && valid_key(self.member_id())
            && valid_key(self.channel())
            && clock(self.observed_at())
            && match self {
                Self::Member(row) => {
                    valid_key(&row.state)
                        && row.address.as_deref().is_none_or(valid_key)
                        && row.role.as_deref().is_none_or(valid_key)
                        && row.version.as_deref().is_none_or(valid_key)
                }
                Self::Statistics(row) => row.view_id.as_deref().is_none_or(valid_key),
            }
    }
}

pub fn mysql_group_point_key(source: &str, group: &str, channel: &str, member: &str) -> Result<String> {
    Ok(digest(
        &serde_json::to_vec(&(source, group, channel, member)).map_err(|_| culprit_model::locate_error!(invalid()))?,
    ))
}

fn clock(value: &str) -> bool {
    value.len() <= 64 && ObservationBounds::new(value, value).is_some()
}

/// A member row as seen by the authenticated server observing the group.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(deny_unknown_fields)]
pub struct GroupRow {
    pub observer: String,
    pub point: MysqlGroupReplicationPoint,
}

impl GroupRow {
    pub fn validate_for(&self, group: &str, observer: &str) -> Result<()> {
        if self.observer != observer || self.point.group_id() != group {
            return Err(culprit_protocol::CollectionStop::SourceChanged.error());
        }
        if !crate::label(observer) || !self.point.is_valid() {
            return Err(invalid());
        }
        Ok(())
    }
}
