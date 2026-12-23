//! What a name or a hidden value is called.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Stands for text that a shared copy hides.
pub const REDACTED_PLACEHOLDER: &str = "[redacted]";

/// What a name in a section or in advice SQL belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate, generic_id)]
pub enum SensitiveKind {
    FilePath,
    HostEndpoint,
    SocketEndpoint,
    Incarnation,
    ConnectionName,
    NativeIdentity,
    NativeQualifierKey,
    NativeQualifierValue,
    Epoch,
    Node,
    ScanId,
    ObservationId,
    SourceName,
    FilterFingerprint,
    QueryId,
    Replica,
    AvailabilityGroup,
    DatabaseName,
    EndpointUrl,
    LoginName,
    SessionId,
    SessionGeneration,
    ReplicationSlot,
    WaitType,
    MetricName,
    CounterKey,
    CounterObject,
    CounterName,
    CounterInstance,
    CounterType,
    ResetGeneration,
    PropertyKey,
    PropertyValue,
    NativeState,
    DiskName,
    PartName,
    PartitionId,
    MutationId,
}

impl SensitiveKind {
    pub const ALL: &'static [Self] = &[
        Self::FilePath,
        Self::HostEndpoint,
        Self::SocketEndpoint,
        Self::Incarnation,
        Self::ConnectionName,
        Self::NativeIdentity,
        Self::NativeQualifierKey,
        Self::NativeQualifierValue,
        Self::Epoch,
        Self::Node,
        Self::ScanId,
        Self::ObservationId,
        Self::SourceName,
        Self::FilterFingerprint,
        Self::QueryId,
        Self::Replica,
        Self::AvailabilityGroup,
        Self::DatabaseName,
        Self::EndpointUrl,
        Self::LoginName,
        Self::SessionId,
        Self::SessionGeneration,
        Self::ReplicationSlot,
        Self::WaitType,
        Self::MetricName,
        Self::CounterKey,
        Self::CounterObject,
        Self::CounterName,
        Self::CounterInstance,
        Self::CounterType,
        Self::ResetGeneration,
        Self::PropertyKey,
        Self::PropertyValue,
        Self::NativeState,
        Self::DiskName,
        Self::PartName,
        Self::PartitionId,
        Self::MutationId,
    ];

    /// Whether a shared report hides labels of this kind. A partition key, the filter of an index and a property that
    /// nobody has vouched for can hold a value of the user's tables. Every other kind names something that a reader
    /// needs to find what is at fault, so it's shown.
    pub fn hides(self) -> bool {
        matches!(self, Self::PartName | Self::PartitionId | Self::FilterFingerprint | Self::PropertyValue)
    }

    /// Stable ASCII kebab-case domain tag mixed into the workspace HMAC input.
    pub const fn domain_tag(self) -> &'static str {
        match self {
            Self::FilePath => "file-path",
            Self::HostEndpoint => "host-endpoint",
            Self::SocketEndpoint => "socket-endpoint",
            Self::Incarnation => "incarnation",
            Self::ConnectionName => "connection-name",
            Self::NativeIdentity => "native-identity",
            Self::NativeQualifierKey => "native-qualifier-key",
            Self::NativeQualifierValue => "native-qualifier-value",
            Self::Epoch => "epoch",
            Self::Node => "node",
            Self::ScanId => "scan-id",
            Self::ObservationId => "observation-id",
            Self::SourceName => "source-name",
            Self::FilterFingerprint => "filter-fingerprint",
            Self::QueryId => "query-id",
            Self::Replica => "replica",
            Self::AvailabilityGroup => "availability-group",
            Self::DatabaseName => "database-name",
            Self::EndpointUrl => "endpoint-url",
            Self::LoginName => "login-name",
            Self::SessionId => "session-id",
            Self::SessionGeneration => "session-generation",
            Self::ReplicationSlot => "replication-slot",
            Self::WaitType => "wait-type",
            Self::MetricName => "metric-name",
            Self::CounterKey => "counter-key",
            Self::CounterObject => "counter-object",
            Self::CounterName => "counter-name",
            Self::CounterInstance => "counter-instance",
            Self::CounterType => "counter-type",
            Self::ResetGeneration => "reset-generation",
            Self::PropertyKey => "property-key",
            Self::PropertyValue => "property-value",
            Self::NativeState => "native-state",
            Self::DiskName => "disk-name",
            Self::PartName => "part-name",
            Self::PartitionId => "partition-id",
            Self::MutationId => "mutation-id",
        }
    }

    /// Fixed placeholder rendered in SQL and plan redaction at the redacted disclosure level.
    /// Keeps existing spellings (`[database]`, `[server]`); every other kind uses `[<domain_tag>]`.
    pub const fn sql_placeholder(self) -> &'static str {
        match self {
            Self::DatabaseName => "[database]",
            Self::HostEndpoint | Self::SocketEndpoint => "[server]",
            Self::FilePath => "[file-path]",
            Self::Incarnation => "[incarnation]",
            Self::ConnectionName => "[connection-name]",
            Self::NativeIdentity => "[native-identity]",
            Self::NativeQualifierKey => "[native-qualifier-key]",
            Self::NativeQualifierValue => "[native-qualifier-value]",
            Self::Epoch => "[epoch]",
            Self::Node => "[node]",
            Self::ScanId => "[scan-id]",
            Self::ObservationId => "[observation-id]",
            Self::SourceName => "[source-name]",
            Self::FilterFingerprint => "[filter-fingerprint]",
            Self::QueryId => "[query-id]",
            Self::Replica => "[replica]",
            Self::AvailabilityGroup => "[availability-group]",
            Self::EndpointUrl => "[endpoint-url]",
            Self::LoginName => "[login-name]",
            Self::SessionId => "[session-id]",
            Self::SessionGeneration => "[session-generation]",
            Self::ReplicationSlot => "[replication-slot]",
            Self::WaitType => "[wait-type]",
            Self::MetricName => "[metric-name]",
            Self::CounterKey => "[counter-key]",
            Self::CounterObject => "[counter-object]",
            Self::CounterName => "[counter-name]",
            Self::CounterInstance => "[counter-instance]",
            Self::CounterType => "[counter-type]",
            Self::ResetGeneration => "[reset-generation]",
            Self::PropertyKey => "[property-key]",
            Self::PropertyValue => "[property-value]",
            Self::NativeState => "[native-state]",
            Self::DiskName => "[disk-name]",
            Self::PartName => "[part-name]",
            Self::PartitionId => "[partition-id]",
            Self::MutationId => "[mutation-id]",
        }
    }
}
