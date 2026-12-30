//! Native replication gauges and their original measurement bindings.
use crate::{capture_dataset::MysqlCaptureDataset, resource_discovery::InstanceRead};
use culprit_check_kit::{
    incident_limit::IncidentLimit,
    replication::{ChannelMeasurement, OwnGauge},
};
use culprit_model::Counter;
use culprit_model::native_counters::{CounterNature, CounterUnit, NativeCounterSet};
use culprit_model::{EngineId, MeasurementScope, NativeIdentity, SourceContinuity, StateSourceCoverage, i18n::Message};
use culprit_protocol::DatasetFields;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::replication_pressure::{ReplicationGaugeSample, ReplicationMeasurement};
use culprit_protocol::{
    CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity, SourcePartition,
    StateSnapshotDescription,
};

use crate::{
    diagnostic_incident::MysqlDiagnosticIncident,
    galera::{MARIADB_GALERA_SOURCE, MariadbGaleraMetadata, MariadbGaleraPoint},
    group_replication::{
        MYSQL_GROUP_STATISTICS_SOURCE, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint, MysqlGroupStatistics,
    },
    incidents,
    member_history::{self, ReplicationMemberReading},
    member_loss::ListedMember,
};

pub const CHANNEL_CAPTURE: &str = "mysql-replication-channels";
pub use crate::replication::CHANNEL_ROW as CHANNEL_SOURCE;

pub fn owns_channel_capture(owner: &EngineId, source: &str) -> bool {
    *owner == crate::ID && source == CHANNEL_CAPTURE
}

#[derive(
    serde::Serialize,
    serde::Deserialize,
    ts_rs::TS,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Debug,
    culprit_model::EngineOwners,
)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MysqlReplicationGauge {
    ChannelLag,
    CertificationQueue,
    ApplierQueue,
    GaleraReceiveQueue,
    GaleraSendQueue,
}

impl ReplicationMeasurement for MysqlReplicationGauge {
    fn accepts_identity(self, key: &NativeRecordIdentity) -> bool {
        match (self, key) {
            (Self::ChannelLag, NativeRecordIdentity::Replication { source, .. }) => source == CHANNEL_SOURCE,
            (Self::CertificationQueue | Self::ApplierQueue, NativeRecordIdentity::Operational { source, .. }) => {
                source == MYSQL_GROUP_STATISTICS_SOURCE
            }
            (Self::GaleraReceiveQueue | Self::GaleraSendQueue, NativeRecordIdentity::Operational { source, .. }) => {
                source == MARIADB_GALERA_SOURCE
            }
            _ => false,
        }
    }

    /// The default channel has an explicitly empty name.
    fn accepts_empty_subject(self) -> bool {
        self == Self::ChannelLag
    }

    fn minimum_growth(self) -> u64 {
        match self {
            Self::ChannelLag => 30,
            Self::CertificationQueue | Self::ApplierQueue | Self::GaleraReceiveQueue | Self::GaleraSendQueue => 100,
        }
    }

    fn change(self, subject: &str, before: u64, after: u64) -> Message {
        let before = self.typed_value(before);
        let after = self.typed_value(after);
        match self {
            Self::ChannelLag => {
                culprit_model::message!(
                    "incident.trend.channel",
                    name = crate::incidents::channel_label(subject),
                    before = before,
                    after = after
                )
            }
            Self::CertificationQueue => {
                culprit_model::message!("incident.trend.certification", name = subject, before = before, after = after)
            }
            Self::ApplierQueue => {
                culprit_model::message!("incident.trend.applier", name = subject, before = before, after = after)
            }
            Self::GaleraReceiveQueue => {
                culprit_model::message!("incident.trend.galera_receive", name = subject, before = before, after = after)
            }
            Self::GaleraSendQueue => {
                culprit_model::message!("incident.trend.galera_send", name = subject, before = before, after = after)
            }
        }
    }

    fn verification(self) -> Message {
        match self {
            Self::ChannelLag => culprit_model::message!("incident.trend.channel.verify"),
            Self::CertificationQueue | Self::ApplierQueue => culprit_model::message!("incident.trend.group.verify"),
            Self::GaleraReceiveQueue | Self::GaleraSendQueue => culprit_model::message!("incident.trend.galera.verify"),
        }
    }

    /// Who or what can hold up the replica, and what shows that.
    fn responsible(self) -> Responsibility {
        match self {
            Self::ChannelLag
            | Self::CertificationQueue
            | Self::ApplierQueue
            | Self::GaleraReceiveQueue
            | Self::GaleraSendQueue => culprit_check_kit::who::REPLICA,
        }
    }
}

impl OwnGauge for MysqlReplicationGauge {
    type Family = incidents::MysqlIncidentFamily;

    fn incident_family(self) -> incidents::MysqlIncidentFamily {
        match self {
            Self::ChannelLag => incidents::MysqlIncidentFamily::Channels,
            Self::CertificationQueue | Self::ApplierQueue => incidents::MysqlIncidentFamily::Group,
            Self::GaleraReceiveQueue | Self::GaleraSendQueue => incidents::MysqlIncidentFamily::Galera,
        }
    }

    fn incident_limit(self) -> IncidentLimit {
        match self {
            Self::ChannelLag
            | Self::CertificationQueue
            | Self::ApplierQueue
            | Self::GaleraReceiveQueue
            | Self::GaleraSendQueue => IncidentLimit::Decided("it grew in three reads in a row"),
        }
    }

    fn typed_value(self, value: u64) -> culprit_model::i18n::MessageValue {
        match self {
            Self::ChannelLag => culprit_model::i18n::MessageValue::Duration(value as f64 * 1000.),
            Self::CertificationQueue | Self::ApplierQueue | Self::GaleraReceiveQueue | Self::GaleraSendQueue => {
                culprit_model::i18n::MessageValue::Digits(value.to_string())
            }
        }
    }

    fn of_channel(measurement: &ChannelMeasurement) -> Option<(Self, u64)> {
        match *measurement {
            ChannelMeasurement::LagSeconds(seconds) => Some((Self::ChannelLag, seconds)),
            ChannelMeasurement::RetainedWalBytes(_) | ChannelMeasurement::SenderReplayBytes(_) => None,
        }
    }
}

pub type GaugeSample = ReplicationGaugeSample<MysqlReplicationGauge>;

fn sample(gauge: MysqlReplicationGauge, binding: &NativeIdentity, subject: &str, value: u64) -> GaugeSample {
    GaugeSample { gauge, binding: binding.clone(), subject: subject.into(), value }
}

fn group_gauges(stats: &MysqlGroupStatistics) -> Vec<GaugeSample> {
    let Some(view) = stats.view_id.as_deref().filter(|v| !v.is_empty()) else { return vec![] };
    let binding = NativeIdentity::new(&stats.member_id)
        .qualified("group", &stats.group_id)
        .qualified("channel", &stats.channel)
        .qualified("view", view);
    gauges(
        &binding,
        &stats.member_id,
        [
            (MysqlReplicationGauge::CertificationQueue, stats.certification_queue),
            (MysqlReplicationGauge::ApplierQueue, stats.applier_queue),
        ],
    )
}

fn galera_gauges(point: &MariadbGaleraPoint) -> Vec<GaugeSample> {
    let Some((node, cluster)) = galera_member(point) else { return vec![] };
    let binding = NativeIdentity::new(node).qualified("cluster", cluster);
    gauges(
        &binding,
        node,
        [
            (MysqlReplicationGauge::GaleraReceiveQueue, point.receive_queue),
            (MysqlReplicationGauge::GaleraSendQueue, point.send_queue),
        ],
    )
}

fn gauges(
    binding: &NativeIdentity,
    subject: &str,
    counters: [(MysqlReplicationGauge, Option<Counter>); 2],
) -> Vec<GaugeSample> {
    counters.into_iter().filter_map(|(gauge, value)| Some(sample(gauge, binding, subject, value?.get()))).collect()
}

pub(crate) fn galera_member(point: &MariadbGaleraPoint) -> Option<(&str, &str)> {
    if !crate::incidents::galera::recovered(point) || point.local_state.as_deref() != Some("4") {
        return None;
    }
    let node = point.node_uuid.as_deref()?;
    let cluster = point.cluster_state_uuid.as_deref()?;
    (crate::instance::valid_uuid(node) && crate::instance::valid_uuid(cluster)).then_some((node, cluster))
}

/// Native metadata from a checked snapshot header and matching scope tag.
pub enum ReplicationCaptureScope<'a> {
    Group(&'a MysqlGroupReplicationMetadata, &'a [StateSourceCoverage]),
    Galera(&'a MariadbGaleraMetadata, &'a StateSourceCoverage),
}

/// Only rows of the matching native family, source and capture window supply a verdict or a reading.
pub struct RecordedReplicationMember<'a> {
    point: ReplicationMemberPoint<'a>,
    canonical_key: bool,
}

enum ReplicationMemberPoint<'a> {
    /// `is_own` says that it's the server that the capture was read on.
    Group {
        point: &'a MysqlGroupReplicationPoint,
        is_own: bool,
        members: Option<u32>,
    },
    Galera(&'a MariadbGaleraPoint),
}

impl ReplicationCaptureScope<'_> {
    pub(crate) fn covers_snapshot<D: From<MysqlCaptureDataset> + PartialEq>(
        &self,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
    ) -> bool {
        snapshot.is_valid()
            && match self {
                Self::Group(metadata, coverage) => {
                    snapshot.dataset == InstanceRead::GroupReplication.dataset()
                        && snapshot.sources == *coverage
                        && crate::group_replication::describes_population(snapshot.records, coverage)
                        && metadata.is_valid()
                }
                Self::Galera(metadata, coverage) => {
                    snapshot.dataset == InstanceRead::Galera.dataset()
                        && snapshot.sources.first() == Some(*coverage)
                        && crate::galera::describes_population(snapshot.records, &snapshot.sources)
                        && metadata.is_valid()
                }
            }
    }

    /// One member's qualified acquisition and native availability, including zero and partial coverage.
    pub fn bind<D: From<MysqlCaptureDataset> + PartialEq>(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
        continuity: &SourceContinuity,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
    ) -> Option<NativeReadContext> {
        if *continuity != SourceContinuity::Unverified || !self.covers_snapshot(snapshot) {
            return None;
        }
        let context = snapshot.read_context(target, partition, None);
        let matching = match self {
            Self::Group(metadata, coverage) => {
                source == crate::group_replication::MYSQL_GROUP_REPLICATION_SOURCE
                    && metadata.admits_context(&context, coverage)
            }
            Self::Galera(metadata, coverage) => source == MARIADB_GALERA_SOURCE && metadata.admits(&context, coverage),
        };
        matching.then_some(context)
    }

    /// Member state and member statistics have independent read outcomes. Neither
    /// source can lend the other a record, even if the combined total is correct.
    pub fn accepts_group_point(&self, context: &NativeReadContext, point: &MysqlGroupReplicationPoint) -> bool {
        let Self::Group(metadata, coverage) = self else { return false };
        coverage.iter().any(|source| source.source == point.source() && source.admits_row())
            && point.fits_capture(metadata, &context.observed_from, &context.observed_until)
    }

    /// How many members the group has, whatever their state is. A server that left its group only lists itself, and
    /// that says nothing about the group.
    fn listed_members(&self) -> Option<u32> {
        let Self::Group(_, coverage) = self else { return None };
        let list = coverage.iter().find(|read| read.source == crate::group_replication::MYSQL_GROUP_MEMBERS_SOURCE)?;
        (list.fully_observed() && list.records > 1).then_some(list.records)
    }

    pub fn accepts_galera_point(&self, context: &NativeReadContext, point: &MariadbGaleraPoint) -> bool {
        let Self::Galera(metadata, coverage) = self else { return false };
        point.matches_capture(context, metadata, coverage)
    }

    pub fn group<'a>(
        &self,
        context: &NativeReadContext,
        point: &'a MysqlGroupReplicationPoint,
        source: &str,
        key: &str,
    ) -> Option<RecordedReplicationMember<'a>> {
        (point.source() == source && self.accepts_group_point(context, point)).then(|| RecordedReplicationMember {
            point: ReplicationMemberPoint::Group {
                point,
                is_own: matches!(&context.target, CollectionTarget::Shared(observer)
                    if observer.native.id == point.member_id()
                        && observer.namespace.qualifiers.get("server_uuid") == Some(&observer.native.id)),
                members: self.listed_members(),
            },
            canonical_key: point.key().as_deref().is_ok_and(|expected| key == expected),
        })
    }

    pub fn galera<'a>(
        &self,
        context: &NativeReadContext,
        point: &'a MariadbGaleraPoint,
        source: &str,
        key: &str,
    ) -> Option<RecordedReplicationMember<'a>> {
        (point.source() == source && self.accepts_galera_point(context, point)).then(|| RecordedReplicationMember {
            point: ReplicationMemberPoint::Galera(point),
            canonical_key: point.key().as_deref().is_ok_and(|expected| key == expected),
        })
    }
}

impl<'a> RecordedReplicationMember<'a> {
    pub fn gauges(&self) -> Vec<GaugeSample> {
        if !self.canonical_key {
            return vec![];
        }
        match self.point {
            ReplicationMemberPoint::Group { point: MysqlGroupReplicationPoint::Statistics(stats), .. } => {
                group_gauges(stats)
            }
            ReplicationMemberPoint::Galera(point) => galera_gauges(point),
            ReplicationMemberPoint::Group { .. } => vec![],
        }
    }

    pub fn reading(&self, reference: &DiagnosticEvidenceRef) -> Option<ReplicationMemberReading> {
        if !self.canonical_key {
            return None;
        }
        match self.point {
            ReplicationMemberPoint::Group {
                point: MysqlGroupReplicationPoint::Statistics(stats),
                is_own: true,
                ..
            } => member_history::group_reading(stats, reference),
            ReplicationMemberPoint::Galera(point) => member_history::galera_reading(point, reference),
            ReplicationMemberPoint::Group { .. } => None,
        }
    }

    /// The member in the list of its group.
    pub fn listed(&self, reference: &DiagnosticEvidenceRef) -> Option<ListedMember> {
        let ReplicationMemberPoint::Group { point: MysqlGroupReplicationPoint::Member(member), is_own, members } =
            self.point
        else {
            return None;
        };
        let row = || ListedMember { reference: reference.clone(), member: (**member).clone(), is_own, members };
        self.canonical_key.then(row)
    }

    pub fn failure(&self) -> Option<MysqlDiagnosticIncident> {
        if !self.canonical_key {
            return None;
        }
        match self.point {
            ReplicationMemberPoint::Group { point: MysqlGroupReplicationPoint::Member(member), members, .. } => {
                incidents::group_member::failure(member, members)
            }
            ReplicationMemberPoint::Galera(point) => incidents::galera::failure(point),
            ReplicationMemberPoint::Group { .. } => None,
        }
    }

    /// The caller checks the canonical evidence reference before recording recovery.
    pub fn healthy(&self) -> Option<incidents::MysqlIncidentFamily> {
        match self.point {
            ReplicationMemberPoint::Group { point: MysqlGroupReplicationPoint::Member(member), .. }
                if incidents::group_member::recovered(member) =>
            {
                Some(incidents::MysqlIncidentFamily::Group)
            }
            ReplicationMemberPoint::Galera(point) if incidents::galera::recovered(point) => {
                Some(incidents::MysqlIncidentFamily::Galera)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub enum ChannelUnit {
    Count,
    Seconds,
}

/// Lend existing native gauges, retaining their declared unit, scope, field and source.
pub trait ChannelMeasurements {
    fn identity(&self) -> &NativeIdentity;
    fn scope(&self) -> MeasurementScope;
    fn property(&self, name: &str) -> Option<&str>;
    fn gauge(&self, key: &str, unit: ChannelUnit, native_fields: &[&str]) -> Option<u64>;
}

impl ChannelMeasurements for NativeCounterSet {
    fn identity(&self) -> &NativeIdentity {
        &self.identity
    }

    fn scope(&self) -> MeasurementScope {
        self.scope
    }

    fn property(&self, name: &str) -> Option<&str> {
        self.properties.get(name).map(String::as_str)
    }

    fn gauge(&self, key: &str, unit: ChannelUnit, native_fields: &[&str]) -> Option<u64> {
        let unit = match unit {
            ChannelUnit::Count => CounterUnit::Count,
            ChannelUnit::Seconds => CounterUnit::Seconds,
        };
        self.counters
            .iter()
            .find(|value| {
                value.key == key
                    && value.native_object == CHANNEL_SOURCE
                    && native_fields.contains(&value.native_name.as_str())
                    && value.unit == unit
                    && value.nature == CounterNature::Gauge
                    && value.scope == self.scope
            })?
            .value
            .integer()
    }
}

pub(crate) fn channel_identity(channel: &str) -> Option<NativeIdentity> {
    Some(NativeIdentity::new(serde_json::to_string(channel).ok()?))
}

pub fn channel_name(data: &impl ChannelMeasurements) -> Option<&str> {
    let channel = data.property("channel")?;
    let native_key = channel_identity(channel)?;
    (data.scope() == MeasurementScope::Server && *data.identity() == native_key).then_some(channel)
}

pub(crate) fn running_channel(data: &impl ChannelMeasurements) -> Option<&str> {
    let channel = channel_name(data)?;
    ["io_running", "sql_running"]
        .iter()
        .all(|key| data.property(key).is_some_and(|v| v.eq_ignore_ascii_case("yes")))
        .then_some(channel)
}

pub fn channel_lag(data: &impl ChannelMeasurements) -> Option<GaugeSample> {
    let channel = running_channel(data)?;
    if data.gauge("configured-delay", ChannelUnit::Seconds, &["sql_delay"])? != 0 {
        return None;
    }
    let server_id = data.gauge("source-server-id", ChannelUnit::Count, &["source_server_id", "master_server_id"])?;
    if server_id == 0 {
        return None;
    }
    let mut binding = data
        .identity()
        .clone()
        .qualified("source_id", server_id.to_string())
        .qualified("host", data.property("source_host")?)
        .qualified("port", data.gauge("source-port", ChannelUnit::Count, &["source_port", "master_port"])?.to_string());
    if let Some(uuid) = data.property("source_uuid") {
        binding = binding.qualified("uuid", uuid);
    }
    let lag = data.gauge("lag-seconds", ChannelUnit::Seconds, &["seconds_behind_source", "seconds_behind_master"])?;
    Some(sample(MysqlReplicationGauge::ChannelLag, &binding, channel, lag))
}

#[cfg(test)]
pub(crate) mod capture_tests;
#[cfg(test)]
mod tests {
    use super::*;

    struct Channel {
        identity: NativeIdentity,
        receiver: &'static str,
        delay: u64,
        server_id: u64,
    }

    impl ChannelMeasurements for Channel {
        fn identity(&self) -> &NativeIdentity {
            &self.identity
        }

        fn scope(&self) -> MeasurementScope {
            MeasurementScope::Server
        }

        fn property(&self, name: &str) -> Option<&str> {
            match name {
                "channel" => Some(""),
                "io_running" => Some(self.receiver),
                "sql_running" => Some("Yes"),
                "source_host" => Some("source.invalid"),
                _ => None,
            }
        }

        fn gauge(&self, key: &str, unit: ChannelUnit, native_fields: &[&str]) -> Option<u64> {
            match (key, unit, native_fields) {
                ("configured-delay", ChannelUnit::Seconds, ["sql_delay"]) => Some(self.delay),
                ("source-server-id", ChannelUnit::Count, ["source_server_id", "master_server_id"]) => {
                    Some(self.server_id)
                }
                ("source-port", ChannelUnit::Count, ["source_port", "master_port"]) => Some(3306),
                ("lag-seconds", ChannelUnit::Seconds, ["seconds_behind_source", "seconds_behind_master"]) => Some(45),
                _ => None,
            }
        }
    }

    #[test]
    fn only_a_synced_node_that_serves_supplies_its_queues() {
        let uuid = || Some("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into());
        let served = |local_state: &str, ready| MariadbGaleraPoint {
            local_state: Some(local_state.into()),
            node_uuid: uuid(),
            cluster_state_uuid: uuid(),
            ..crate::saved_cluster::tests::node("12:00", 0, ready)
        };
        assert!(galera_member(&served("4", true)).is_some());
        assert!(galera_member(&served("2", true)).is_none(), "it gives another node its data");
        assert!(galera_member(&served("4", false)).is_none(), "it serves nobody");
    }

    #[test]
    fn only_a_running_unconfigured_channel_with_a_native_source_identity_supplies_lag() {
        let mut channel = Channel { identity: NativeIdentity::new("\"\""), receiver: "Yes", delay: 0, server_id: 7 };
        let observed = channel_lag(&channel).unwrap();
        assert_eq!(observed.subject, "");
        assert_eq!(observed.value, 45);
        assert_eq!(observed.binding.qualifiers.get("source_id").map(String::as_str), Some("7"));
        channel.delay = 1;
        assert!(channel_lag(&channel).is_none());
        channel.delay = 0;
        channel.receiver = "No";
        assert!(channel_lag(&channel).is_none());
        channel.receiver = "Yes";
        channel.server_id = 0;
        assert!(channel_lag(&channel).is_none());
        channel.server_id = 7;
        channel.identity = channel.identity.qualified("unobserved", "foreign");
        assert!(channel_lag(&channel).is_none());
    }
}
