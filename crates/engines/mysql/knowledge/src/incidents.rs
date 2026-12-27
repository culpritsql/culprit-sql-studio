//! First-party diagnostics from authenticated native replication and allocator observations.
use culprit_model::i18n::MessageValue;
use culprit_model::{i18n::Message, message};
use std::collections::BTreeMap;

use culprit_model::{MeasurementScope, SharedResourceKind};
use culprit_model::{NativeIdentity, ids::valid_evidence_key as valid_key, resources::SequenceCapacity};
use culprit_protocol::{CollectionTarget, SourcePartition, own_incidents::IncidentFamily};

use crate::{
    galera::{MARIADB_GALERA_SOURCE, MARIADB_SERVER_UID_NAMESPACE, MariadbGaleraPoint},
    group_replication::{GroupMemberName, MYSQL_GROUP_REPLICATION_SOURCE, MysqlGroupMember},
    replication_trends::{ChannelMeasurements, ChannelUnit, channel_name, owns_channel_capture},
};

pub const SOURCE_PREFIX: &str = "mysql-";
pub const ALLOCATOR_CAPTURE: &str = "mysql-information_schema.tables";
pub const GLOBAL_STATUS_CAPTURE: &str = "mysql-global-status";
pub const ALLOCATOR_SOURCE: &str = "information_schema.tables";
pub const ALLOCATOR_OBJECT: &str = "auto-increment";
pub const NEXT_VALUE: &str = "next_value";

pub fn telemetry_source(native_source: &str) -> String {
    format!("{SOURCE_PREFIX}{native_source}")
}

#[derive(
    serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners,
)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MysqlIncidentFamily {
    #[serde(rename = "mysql-allocators")]
    Allocators,
    #[serde(rename = "mysql-channels")]
    Channels,
    #[serde(rename = "mysql-digests")]
    Digests,
    #[serde(rename = "mysql-operational")]
    GlobalStatus,
    #[serde(rename = "maria-thread-pool")]
    ThreadPool,
    #[serde(rename = "galera-component")]
    Galera,
    #[serde(rename = "group-membership")]
    Group,
}

impl IncidentFamily for MysqlIncidentFamily {
    fn measurement(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
    ) -> Option<MeasurementScope> {
        use MeasurementScope::{Database, Server};
        if target.engine() != crate::ID {
            return None;
        }
        let instance = || partition.diagnostic_member(target, |kind| kind == SharedResourceKind::Instance).ok();
        match (self, target) {
            (Self::Allocators, CollectionTarget::Database(_))
                if source == ALLOCATOR_CAPTURE && *partition == SourcePartition::Target =>
            {
                Some(Database)
            }
            (Self::GlobalStatus, CollectionTarget::Database(_))
                if source == GLOBAL_STATUS_CAPTURE && *partition == SourcePartition::Target =>
            {
                Some(Server)
            }
            (Self::Channels, CollectionTarget::Database(_)) if owns_channel_capture(&target.engine(), source) => {
                instance().map(|_| Server)
            }
            (Self::Digests, _) if crate::digest_history::is_capture_origin(target, source) => {
                instance().map(|_| Database)
            }
            (Self::ThreadPool, CollectionTarget::Shared(_))
                if source == crate::thread_pool::MARIADB_THREAD_POOL_GROUPS =>
            {
                (instance()?.namespace == NativeIdentity::new(MARIADB_SERVER_UID_NAMESPACE)).then_some(Server)
            }
            (Self::Galera, CollectionTarget::Shared(_)) if source == MARIADB_GALERA_SOURCE => {
                instance().map(|_| Server)
            }
            (Self::Group, CollectionTarget::Shared(_)) if source == MYSQL_GROUP_REPLICATION_SOURCE => {
                instance().map(|_| Server)
            }
            _ => None,
        }
    }
}

/// What the server itself says about why a replica stopped.
#[derive(
    serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners,
)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MysqlVerdict {
    /// The source has already removed transactions that the replica still needs.
    #[serde(rename = "mysql-source-purged-gtids")]
    SourcePurgedGtids,
}

#[derive(serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MysqlChannelFailure {
    pub channel: String,
    pub receiver: Option<u32>,
    pub applier: Option<u32>,
}

pub fn channel_failure(data: &impl ChannelMeasurements) -> Option<MysqlChannelFailure> {
    let channel = channel_name(data)?;
    let receiver = stopped_thread(data, "io_running", "io-error-code", "last_io_errno");
    let applier = stopped_thread(data, "sql_running", "sql-error-code", "last_sql_errno");
    (receiver.is_some() || applier.is_some()).then(|| MysqlChannelFailure {
        channel: channel.to_owned(),
        receiver,
        applier,
    })
}

fn stopped_thread(data: &impl ChannelMeasurements, state: &str, key: &str, field: &str) -> Option<u32> {
    if !data.property(state)?.eq_ignore_ascii_case("no") {
        return None;
    }
    u32::try_from(data.gauge(key, ChannelUnit::Count, &[field])?).ok().filter(|code| *code > 0)
}

pub fn channel_is_running(data: &impl ChannelMeasurements) -> bool {
    crate::replication_trends::running_channel(data).is_some()
}

impl MysqlChannelFailure {
    pub fn is_valid(&self) -> bool {
        (self.channel.is_empty() || valid_key(&self.channel))
            && (self.receiver.is_some() || self.applier.is_some())
            && self.receiver != Some(0)
            && self.applier != Some(0)
    }

    pub fn accepts_identity(&self, identity: &culprit_protocol::NativeRecordIdentity) -> bool {
        let culprit_protocol::NativeRecordIdentity::Replication { source, key } = identity else { return false };
        source == crate::replication_trends::CHANNEL_SOURCE
            && crate::replication_trends::channel_identity(&self.channel)
                .and_then(|identity| identity.key().ok())
                .as_ref()
                == Some(key)
    }

    pub fn purged_gtid_subject(&self) -> Option<MysqlPurgedGtids<'_>> {
        MysqlPurgedGtids::for_receiver(&self.channel, self.receiver)
    }
}

pub(crate) fn channel_label(channel: &str) -> MessageValue {
    if channel.is_empty() { message!("incident.native.channel.default").into() } else { channel.into() }
}

impl MysqlChannelFailure {
    pub fn title(&self) -> Message {
        let name = channel_label(&self.channel);
        match (self.receiver, self.applier) {
            (Some(r), Some(a)) => {
                message!(
                    "incident.native.channel.both",
                    channel = name,
                    receiver = MessageValue::Digits(r.to_string()),
                    applier = MessageValue::Digits(a.to_string())
                )
            }
            (Some(code), _) => {
                message!(
                    "incident.native.channel.receiver",
                    channel = name,
                    code = MessageValue::Digits(code.to_string())
                )
            }
            (_, Some(code)) => {
                message!(
                    "incident.native.channel.applier",
                    channel = name,
                    code = MessageValue::Digits(code.to_string())
                )
            }
            _ => message!("incident.native.channel.unknown", channel = name),
        }
    }

    pub fn guidance(&self) -> Message {
        match (self.receiver, self.applier) {
            (_, Some(1062)) => message!("incident.native.channel.duplicate"),
            (_, Some(1032)) => message!("incident.native.channel.missing"),
            (Some(1045), _) => message!("incident.native.channel.denied"),
            _ => message!("incident.native.channel.next"),
        }
    }
}

pub struct MysqlPurgedGtids<'a> {
    channel: &'a str,
}

impl<'a> MysqlPurgedGtids<'a> {
    pub const PROPERTY: &'static str = crate::replication::IO_SOURCE_ERROR_PROPERTY;
    pub const SOURCE_ERROR: &'static str = crate::replication::PURGED_REQUIRED_GTIDS;

    pub fn from_channel(data: &'a impl ChannelMeasurements) -> Option<Self> {
        if data.property(Self::PROPERTY)? != Self::SOURCE_ERROR
            || data.gauge("auto-position", ChannelUnit::Count, &["auto_position"])? != 1
        {
            return None;
        }
        let channel = channel_name(data)?;
        Self::for_receiver(channel, stopped_thread(data, "io_running", "io-error-code", "last_io_errno"))
    }

    /// The caller has already authenticated the first-party verdict when rendering stored incident detail.
    pub fn for_receiver(channel: &'a str, code: Option<u32>) -> Option<Self> {
        matches!(code, Some(1236 | 13114)).then_some(Self { channel })
    }

    pub fn explanation(&self) -> Message {
        message!("incident.mysql.purged_gtids.receiver", channel = channel_label(self.channel))
    }

    pub fn investigation(&self) -> Message {
        message!("incident.mysql.purged_gtids.investigate")
    }

    pub fn from_replication_sample(
        source: &str,
        point: &'a culprit_model::replication::NativeReplicationSample,
    ) -> Option<Self> {
        if source != crate::replication_trends::CHANNEL_SOURCE || !point.is_valid() {
            return None;
        }
        Self::from_channel(&point.measurements)
    }
}

pub fn channel_failure_from_sample(
    source: &str,
    point: &culprit_model::replication::NativeReplicationSample,
) -> Option<MysqlChannelFailure> {
    (source == crate::replication_trends::CHANNEL_SOURCE).then(|| channel_failure(&point.measurements)).flatten()
}

pub fn channel_running_from_sample(source: &str, point: &culprit_model::replication::NativeReplicationSample) -> bool {
    source == crate::replication_trends::CHANNEL_SOURCE && channel_is_running(&point.measurements)
}

#[derive(Clone, Copy)]
pub enum GaleraFailure {
    NonPrimary,
    Disconnected,
}

impl GaleraFailure {
    pub fn title(self) -> Message {
        match self {
            Self::NonPrimary => message!("incident.native.galera.non_primary"),
            Self::Disconnected => message!("incident.native.galera.disconnected"),
        }
    }

    pub fn guidance() -> Message {
        message!("incident.native.galera.next")
    }

    pub fn verification() -> Message {
        message!("incident.native.galera.verify")
    }
}

pub fn galera_failure(point: &MariadbGaleraPoint) -> Option<GaleraFailure> {
    let status = point.component_status.as_deref()?;
    if status.eq_ignore_ascii_case("non-primary") {
        Some(GaleraFailure::NonPrimary)
    } else if status.eq_ignore_ascii_case("disconnected") && point.connected == Some(false) {
        Some(GaleraFailure::Disconnected)
    } else {
        None
    }
}

pub fn galera_recovered(point: &MariadbGaleraPoint) -> bool {
    point.ready == Some(true)
        && point.connected == Some(true)
        && point.component_status.as_deref().is_some_and(|state| state.eq_ignore_ascii_case("Primary"))
}

#[derive(Clone, Copy)]
pub enum GroupMemberFailure {
    Error,
    Unreachable,
}

impl GroupMemberFailure {
    pub fn title(self, member: &GroupMemberName) -> Message {
        match self {
            Self::Error => message!("incident.native.group.error", member = member.shown()),
            Self::Unreachable => message!("incident.native.group.unreachable", member = member.shown()),
        }
    }

    pub fn guidance(self) -> Message {
        match self {
            Self::Error => message!("incident.native.group.next"),
            Self::Unreachable => message!("incident.native.group.reachability"),
        }
    }

    pub fn verification() -> Message {
        message!("incident.native.group.verify")
    }
}

/// A group takes out a member that it can't reach for a few seconds, and then no server lists it. A server that left
/// its group itself doesn't list the others any more.
pub fn member_left_out(member: &GroupMemberName, members: Option<u32>) -> Vec<Message> {
    let whole =
        |members| message!("incident.mysql.group.whole_again", members = MessageValue::Count(f64::from(members)));
    [message!("incident.mysql.group.left_out", member = member.shown())].into_iter().chain(members.map(whole)).collect()
}

pub fn group_failure(member: &MysqlGroupMember) -> Option<GroupMemberFailure> {
    match member.state.as_str() {
        "ERROR" => Some(GroupMemberFailure::Error),
        "UNREACHABLE" => Some(GroupMemberFailure::Unreachable),
        _ => None,
    }
}

pub fn group_recovered(member: &MysqlGroupMember) -> bool {
    member.state == "ONLINE"
}

/// Qualify the original native catalog row before interpreting its allocator gauge.
pub fn recorded_allocator(
    database: &str,
    source: &str,
    point: &culprit_model::catalog::NativeCatalogCounters,
) -> Option<SequenceCapacity> {
    use culprit_model::native_counters::{CounterNature, CounterUnit};

    if source != ALLOCATOR_SOURCE || point.catalog.object_type != ALLOCATOR_OBJECT {
        return None;
    }
    let gauge = point.counters.sample(NEXT_VALUE, source, NEXT_VALUE, CounterUnit::Count, CounterNature::Gauge)?;
    allocator_capacity(database, &point.catalog.identity, &point.catalog.properties, gauge.value.integer()?)
}

fn allocator_capacity(
    database: &str,
    id: &NativeIdentity,
    properties: &BTreeMap<String, String>,
    current: u64,
) -> Option<SequenceCapacity> {
    let name = properties.get("name")?;
    if id.qualifiers.get("schema")? != database || id.id != serde_json::to_string(&[name]).ok()? {
        return None;
    }
    let step = culprit_model::Counter::parse(properties.get("step")?).ok()?.get();
    if step == 0 {
        return None;
    }
    crate::auto_increment::capacity(
        name.clone(),
        properties.get("table_name").cloned(),
        properties.get("column_type")?,
        current.to_string(),
        step.to_string(),
    )
}

pub fn channel_failure_verification() -> Message {
    message!("incident.native.channel.verify")
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::MeasurementScope;

    struct Receiver {
        identity: NativeIdentity,
        state: &'static str,
        marker: Option<&'static str>,
        auto_position: u64,
    }

    impl ChannelMeasurements for Receiver {
        fn identity(&self) -> &NativeIdentity {
            &self.identity
        }
        fn scope(&self) -> MeasurementScope {
            MeasurementScope::Server
        }
        fn property(&self, name: &str) -> Option<&str> {
            match name {
                "channel" => Some(""),
                "io_running" => Some(self.state),
                "sql_running" => Some("Yes"),
                MysqlPurgedGtids::PROPERTY => self.marker,
                _ => None,
            }
        }
        fn gauge(&self, key: &str, unit: ChannelUnit, native_fields: &[&str]) -> Option<u64> {
            match (key, unit, native_fields) {
                ("io-error-code", ChannelUnit::Count, ["last_io_errno"]) => Some(1236),
                ("auto-position", ChannelUnit::Count, ["auto_position"]) => Some(self.auto_position),
                _ => None,
            }
        }
    }

    #[test]
    fn receiver_error_alone_never_establishes_a_first_party_purged_gtid_verdict() {
        let mut receiver =
            Receiver { identity: NativeIdentity::new("\"\""), state: "No", marker: None, auto_position: 1 };
        assert_eq!(channel_failure(&receiver).unwrap().receiver, Some(1236));
        assert!(MysqlPurgedGtids::from_channel(&receiver).is_none());
        receiver.marker = Some(MysqlPurgedGtids::SOURCE_ERROR);
        assert!(MysqlPurgedGtids::from_channel(&receiver).is_some());
        receiver.auto_position = 0;
        assert!(MysqlPurgedGtids::from_channel(&receiver).is_none());
        receiver.auto_position = 1;
        receiver.state = "Connecting";
        assert!(MysqlPurgedGtids::from_channel(&receiver).is_none());
        assert!(!channel_is_running(&receiver));
        receiver.state = "Yes";
        assert!(channel_is_running(&receiver));
        assert!(MysqlPurgedGtids::from_channel(&receiver).is_none());
    }

    #[test]
    fn allocator_requires_the_native_database_and_canonical_positive_increment() {
        let id = NativeIdentity::new("[\"items.id\"]").qualified("schema", "shop");
        let mut properties = BTreeMap::from([
            ("name".into(), "items.id".into()),
            ("table_name".into(), "items".into()),
            ("column_type".into(), "bigint unsigned".into()),
            ("step".into(), "2".into()),
        ]);
        let capacity = allocator_capacity("shop", &id, &properties, u64::MAX).unwrap();
        assert_eq!(capacity.maximum, "18446744073709551615");
        assert!(allocator_capacity("foreign", &id, &properties, 1).is_none());
        properties.insert("step".into(), "02".into());
        assert!(allocator_capacity("shop", &id, &properties, 1).is_none());
    }
}
