//! First-party diagnostics from authenticated native replication and allocator observations.
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::i18n::MessageValue;
use culprit_model::{derived_diagnosis::DerivedPartKind, i18n::Message, message};
use std::collections::BTreeMap;

use culprit_model::{MeasurementScope, SharedResourceKind};
use culprit_model::{NativeIdentity, ids::valid_evidence_key as valid_key, resources::SequenceCapacity};
use culprit_protocol::{
    CollectionTarget, NativeRecordIdentity, SourcePartition,
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    own_incidents::{IncidentDetail, IncidentFamily},
    recipes::{Asks, First, Opener},
};

use crate::{
    diagnostic_incident::MysqlDiagnosticIncident,
    galera::{MARIADB_GALERA_SOURCE, MARIADB_SERVER_UID_NAMESPACE},
    group_replication::MYSQL_GROUP_REPLICATION_SOURCE,
    replica_writers::{DUPLICATE_KEY, MISSING_ROW},
    replication_trends::{ChannelMeasurements, ChannelUnit, channel_name, owns_channel_capture},
};

pub mod galera;
pub mod group_member;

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
    /// The login of this server that its source refused. Not there if it was set up without one.
    pub refused_login: Option<String>,
    /// The source had already removed transactions that this server still needs.
    pub source_purged: bool,
}

/// Access denied.
const REFUSED: u32 = 1045;

pub fn channel_failure(data: &impl ChannelMeasurements) -> Option<MysqlChannelFailure> {
    let channel = channel_name(data)?;
    let applier = stopped_thread(data, "sql_running", "sql-error-code", "last_sql_errno");
    let receiver = stopped_receiver(data).or_else(|| receiver_that_tries_again(data).filter(|_| applier.is_none()));
    let login = data.property("source_user").filter(|login| receiver == Some(REFUSED) && valid_key(login));
    (receiver.is_some() || applier.is_some()).then(|| MysqlChannelFailure {
        channel: channel.to_owned(),
        receiver,
        applier,
        refused_login: login.map(str::to_owned),
        source_purged: MysqlPurgedGtids::from_channel(data).is_some(),
    })
}

fn stopped_thread(data: &impl ChannelMeasurements, state: &str, key: &str, field: &str) -> Option<u32> {
    error_in_state(data, (state, "no"), key, field)
}

fn stopped_receiver(data: &impl ChannelMeasurements) -> Option<u32> {
    stopped_thread(data, "io_running", "io-error-code", "last_io_errno")
}

/// A refused login or a source that nobody reaches doesn't stop the receiver. MariaDB's default settings let it try for
/// weeks, and the replica gets nothing all that time.
fn receiver_that_tries_again(data: &impl ChannelMeasurements) -> Option<u32> {
    error_in_state(data, ("io_running", "connecting"), "io-error-code", "last_io_errno")
}

fn error_in_state(
    data: &impl ChannelMeasurements,
    (thread, state): (&str, &str),
    key: &str,
    field: &str,
) -> Option<u32> {
    if !data.property(thread)?.eq_ignore_ascii_case(state) {
        return None;
    }
    u32::try_from(data.gauge(key, ChannelUnit::Count, &[field])?).ok().filter(|code| *code > 0)
}

/// The next try works after a short restart of the source, so a receiver that still tries has to fail in two reads.
pub fn channel_extent(data: &impl ChannelMeasurements) -> Option<Extent> {
    let failure = channel_failure(data)?;
    let is_tried_again = failure.receiver.is_some() && receiver_that_tries_again(data).is_some();
    Some(Extent { is_tried_again, ..Extent::default() })
}

pub fn channel_is_running(data: &impl ChannelMeasurements) -> bool {
    crate::replication_trends::running_channel(data).is_some()
}

impl DeclaredCase for MysqlChannelFailure {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: &[Opener::Read("mysql.replication", First::All("The server shows every channel that it has."))],
        asks: Asks::Reads(&["mysql.replica-writers"]),
        limit: IncidentLimit::Once("the replica gets no more changes"),
        responsible: crate::who::CHANNEL,
        names: &[
            Names::Part {
                kind: DerivedPartKind::Login,
                shown_by: PartEvidence::EngineReported,
                name: |failure| failure.refused_login.as_deref().map(PartName::new),
            },
            // Somebody can also have removed the logs by hand.
            Names::Part {
                kind: DerivedPartKind::Setting,
                shown_by: PartEvidence::Likely,
                name: |failure| failure.source_purged.then(|| PartName::new("binlog_expire_logs_seconds")),
            },
        ],
        // The server is started again, but the source of a channel is as it was.
        over: IncidentRecovery::CompleteScope(AfterRestart::GoesOn),
        shown_by: |failure| failure.names_an_error().then(Extent::default),
        words: CaseWords {
            title: Self::title,
            next_step: Self::next_step,
            verify: |_| message!("incident.native.channel.verify"),
        },
    };
}

impl IncidentCase for MysqlChannelFailure {
    type Incident = MysqlDiagnosticIncident;

    fn family(&self) -> MysqlIncidentFamily {
        MysqlIncidentFamily::Channels
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        let NativeRecordIdentity::Replication { source, key } = identity else { return false };
        source == crate::replication_trends::CHANNEL_SOURCE
            && crate::replication_trends::channel_identity(&self.channel)
                .and_then(|identity| identity.key().ok())
                .as_ref()
                == Some(key)
    }

    /// It names its row, and no other shows it.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }

    fn explained_by(&self, MysqlVerdict::SourcePurgedGtids: &MysqlVerdict) -> Option<IncidentDetail> {
        let purged = MysqlPurgedGtids::for_receiver(&self.channel, self.receiver)?;
        Some(IncidentDetail { explanation: purged.explanation(), investigation: Some(purged.investigation()) })
    }
}

impl MysqlChannelFailure {
    fn names_an_error(&self) -> bool {
        (self.channel.is_empty() || valid_key(&self.channel))
            && (self.receiver.is_some() || self.applier.is_some())
            && self.receiver != Some(0)
            && self.applier != Some(0)
            && self.refused_login.as_ref().is_none_or(|login| self.receiver == Some(REFUSED) && valid_key(login))
            && (!self.source_purged || MysqlPurgedGtids::for_receiver(&self.channel, self.receiver).is_some())
    }
}

pub(crate) fn channel_label(channel: &str) -> MessageValue {
    if channel.is_empty() { message!("incident.native.channel.default").into() } else { channel.into() }
}

impl MysqlChannelFailure {
    fn title(&self) -> Message {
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

    fn next_step(&self) -> Message {
        match (self.receiver, self.applier) {
            (_, Some(DUPLICATE_KEY)) => message!("incident.mysql.channel.duplicate"),
            (_, Some(MISSING_ROW)) => message!("incident.mysql.channel.missing"),
            (Some(REFUSED), _) => message!("incident.native.channel.denied"),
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
        Self::for_receiver(channel, stopped_receiver(data))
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

pub fn channel_extent_from_sample(
    source: &str,
    point: &culprit_model::replication::NativeReplicationSample,
) -> Option<Extent> {
    (source == crate::replication_trends::CHANNEL_SOURCE).then(|| channel_extent(&point.measurements)).flatten()
}

pub fn channel_running_from_sample(source: &str, point: &culprit_model::replication::NativeReplicationSample) -> bool {
    source == crate::replication_trends::CHANNEL_SOURCE && channel_is_running(&point.measurements)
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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::MeasurementScope;

    struct Receiver {
        identity: NativeIdentity,
        state: &'static str,
        error: u64,
        login: &'static str,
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
                "source_user" => Some(self.login),
                MysqlPurgedGtids::PROPERTY => self.marker,
                _ => None,
            }
        }
        fn gauge(&self, key: &str, unit: ChannelUnit, native_fields: &[&str]) -> Option<u64> {
            match (key, unit, native_fields) {
                ("io-error-code", ChannelUnit::Count, ["last_io_errno"]) => Some(self.error),
                ("auto-position", ChannelUnit::Count, ["auto_position"]) => Some(self.auto_position),
                _ => None,
            }
        }
    }

    fn stopped_with(error: u64, marker: Option<&'static str>) -> Receiver {
        let identity = NativeIdentity::new("\"\"");
        Receiver { identity, state: "No", error, login: "repl", marker, auto_position: 1 }
    }

    /// Every channel has a login, so only the error says that it had a part.
    #[test]
    fn a_failure_has_the_login_only_if_that_was_refused_and_the_purge_only_if_the_server_said_it() {
        let failure = |error, marker| {
            let failure = channel_failure(&stopped_with(error, marker)).unwrap();
            (failure.receiver.unwrap(), failure.refused_login, failure.source_purged)
        };
        assert_eq!(failure(1045, None), (1045, Some("repl".into()), false));
        assert_eq!(failure(2003, None), (2003, None, false));
        assert_eq!(failure(1236, None), (1236, None, false));
        assert_eq!(failure(1236, Some(MysqlPurgedGtids::SOURCE_ERROR)), (1236, None, true));
    }

    /// Somebody can set up a channel without a login, and the source refuses that too. The incident needs no name.
    #[test]
    fn a_refused_channel_without_a_login_is_a_failure_like_any_other() {
        let failure = channel_failure(&Receiver { login: "", ..stopped_with(1045, None) }).unwrap();
        assert_eq!((failure.receiver, &failure.refused_login), (Some(1045), &None));
        assert!(failure.names_an_error());
    }

    #[test]
    fn a_receiver_that_still_tries_needs_a_second_read_and_one_that_gave_up_doesnt() {
        let needs_another = |state, error| {
            let seen = channel_extent(&Receiver { state, ..stopped_with(error, None) })?;
            Some(seen.is_tried_again)
        };
        assert_eq!(needs_another("Connecting", 1045), Some(true));
        assert_eq!(needs_another("No", 1045), Some(false));
        assert_eq!(needs_another("Connecting", 0), None, "its first try has no result yet");
        assert_eq!(needs_another("Yes", 1045), None);
    }

    #[test]
    fn receiver_error_alone_never_establishes_a_first_party_purged_gtid_verdict() {
        let mut receiver = stopped_with(1236, None);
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
    fn a_stopped_channel_has_the_number_of_an_error_and_never_zero() {
        let failure = |channel: &str, receiver, applier| MysqlChannelFailure {
            channel: channel.into(),
            receiver,
            applier,
            refused_login: None,
            source_purged: false,
        };
        let names_an_error = |channel: &str, receiver, applier| failure(channel, receiver, applier).names_an_error();
        // The default channel has an empty name.
        for channel in ["", "east"] {
            for (receiver, applier) in [(Some(1236), None), (None, Some(1062)), (Some(1236), Some(1062))] {
                assert!(names_an_error(channel, receiver, applier), "{receiver:?} {applier:?}");
            }
            for (receiver, applier) in [(None, None), (Some(0), Some(1062)), (Some(1236), Some(0))] {
                assert!(!names_an_error(channel, receiver, applier), "{receiver:?} {applier:?}");
            }
        }
        assert!(!names_an_error("a\nb", Some(1236), None));
        // Only an error about it says that a login was refused, or that the source removed something.
        for (receiver, login, purged) in [(1045, true, false), (1236, false, true), (2003, false, false)] {
            let named = |refused_login: Option<&str>, source_purged| {
                let refused_login = refused_login.map(str::to_owned);
                MysqlChannelFailure { refused_login, source_purged, ..failure("east", Some(receiver), None) }
                    .names_an_error()
            };
            assert_eq!((named(Some("repl"), false), named(None, true)), (login, purged), "{receiver}");
        }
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
