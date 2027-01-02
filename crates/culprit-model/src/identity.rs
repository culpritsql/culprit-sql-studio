//! Recorded identities and their intrinsic validation and comparisons.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    EngineId, OriginalName,
    ids::valid_evidence_key as valid_key,
    time::{Comparison, ComparisonReason, MeasurementContext},
    wire_leaves::Counter,
};

/// A GUID encoded as 8-4-4-4-12 hexadecimal digits.
pub fn native_guid(id: &str) -> bool {
    id.len() == 36
        && id
            .bytes()
            .enumerate()
            .all(|(index, byte)| if [8, 13, 18, 23].contains(&index) { byte == b'-' } else { byte.is_ascii_hexdigit() })
}

/// Result of rechecking the captured request after a focused read.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(rename_all = "kebab-case")]
pub enum BlockingRequestState {
    NotRead,
    SameStatement,
    Changed,
    Missing,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum FocusedRequestBinding {
    Independent,
    Matched,
    UnverifiedOriginalScope,
    ParticipantMissing,
    ParticipantChanged,
}

impl FocusedRequestBinding {
    /// Whether the read that looked for the request found it over, or at work on something else.
    pub fn is_gone(self) -> bool {
        matches!(self, Self::ParticipantMissing | Self::ParticipantChanged)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum FocusedRequestMembership {
    Observed,
    NotObserved,
    Unavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum SessionLifecycle {
    Running,
    Idle,
    PoolResetPrelogin,
    Connecting,
    Unknown,
}

/// What a captured activity row establishes about database membership.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(rename_all = "kebab-case")]
pub enum ActivityScopeBasis {
    RequestDatabase,
    TransactionDatabase,
    SessionDatabase,
    BlockingReference,
    OtherDatabase,
    /// One actual user-session/current-request census on the qualified native instance, never DB membership.
    InstanceMember,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DatabaseLocation {
    Server { host: String, port: u16, instance: Option<String> },
    Socket { directory: String, port: u16 },
    File { path: String },
    Unknown,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DatabaseIdentity {
    pub engine: EngineId,
    pub database: String,
    pub location: DatabaseLocation,
    // An engine-provided incarnation, when available. Never inferred from a database name or server start time.
    pub incarnation: Option<String>,
}

pub(crate) fn database_name_known(name: &str) -> bool {
    !name.trim().is_empty() && name != crate::REDACTED_PLACEHOLDER
}

impl DatabaseIdentity {
    pub fn server(engine: EngineId, database: &str, host: &str, port: u16, instance: Option<String>) -> Self {
        Self {
            engine,
            database: database.into(),
            location: if host.trim().starts_with('/') {
                DatabaseLocation::Socket { directory: host.trim().into(), port }
            } else {
                DatabaseLocation::Server {
                    host: host.trim().trim_end_matches('.').to_ascii_lowercase(),
                    port,
                    instance,
                }
            },
            incarnation: None,
        }
    }
    pub fn file(engine: EngineId, database: impl Into<String>, path: String) -> Self {
        Self { engine, database: database.into(), location: DatabaseLocation::File { path }, incarnation: None }
    }

    pub fn same_telemetry_resource(&self, other: &Self) -> bool {
        DatabaseScope::of(self) == DatabaseScope::of(other)
    }

    pub fn scoped_id(&self, domain: &str, source: &str, identity: &impl Serialize) -> crate::Result<String> {
        let database = DatabaseScope::of(self);
        crate::Digest::json(&(domain, database, source, identity))
            .map(crate::Digest::into_string)
            .map_err(|_| crate::Error::internal(crate::t!("collection.invalid_source")))
    }

    /// Stable resource identity for telemetry destinations; endpoints remain evidence when native identity is absent.
    pub fn telemetry_id(&self) -> crate::Result<String> {
        self.scoped_id("database-resource-v1", "", &())
    }

    /// Serialized identity when it establishes enough endpoint or incarnation provenance to compare two acquisitions.
    pub fn comparable_wire(&self) -> crate::Result<Option<String>> {
        if !self.comparison(self).allows_comparison() {
            return Ok(None);
        }
        serde_json::to_string(self).map(Some).map_err(|_| crate::EngineRefusal::InvalidSource.into())
    }

    pub fn comparison(&self, other: &Self) -> Comparison {
        use ComparisonReason::*;
        let different = |reason| Comparison::Incompatible(reason);
        if self.engine != other.engine {
            return different(DifferentEngine);
        }
        if !database_name_known(&self.database) || !database_name_known(&other.database) {
            return different(UnknownIdentity);
        }
        if matches!((&self.incarnation, &other.incarnation), (Some(a), Some(b)) if a == crate::REDACTED_PLACEHOLDER || b == crate::REDACTED_PLACEHOLDER)
        {
            return different(UnknownIdentity);
        }
        if matches!((&self.incarnation, &other.incarnation), (Some(a), Some(b)) if a != b) {
            return different(DifferentDatabase);
        }
        if self.incarnation.is_some() != other.incarnation.is_some() {
            return different(UnknownIdentity);
        }
        match (&self.location, &other.location) {
            // A database's name alone says nothing about which server it is on.
            (DatabaseLocation::Unknown, _) | (_, DatabaseLocation::Unknown) => different(UnknownIdentity),
            (
                DatabaseLocation::Server { host: a, port: ap, instance: ai },
                DatabaseLocation::Server { host: b, port: bp, instance: bi },
            ) => {
                if a.trim().is_empty()
                    || b.trim().is_empty()
                    || a == crate::REDACTED_PLACEHOLDER
                    || b == crate::REDACTED_PLACEHOLDER
                    || ai.as_deref() == Some(crate::REDACTED_PLACEHOLDER)
                    || bi.as_deref() == Some(crate::REDACTED_PLACEHOLDER)
                    || *ap == 0
                    || *bp == 0
                {
                    return different(UnknownIdentity);
                }
                if !a.trim().trim_end_matches('.').eq_ignore_ascii_case(b.trim().trim_end_matches('.'))
                    || ap != bp
                    || ai != bi
                {
                    return different(DifferentEndpoint);
                }
                if self.database != other.database {
                    return different(DifferentDatabase);
                }
                Comparison::Compatible
            }
            (DatabaseLocation::File { path: a }, DatabaseLocation::File { path: b }) => {
                if a.is_empty() || b.is_empty() || a == crate::REDACTED_PLACEHOLDER || b == crate::REDACTED_PLACEHOLDER
                {
                    different(UnknownIdentity)
                } else if a != b {
                    different(DifferentEndpoint)
                } else {
                    // A symlink can give the same canonical file a different display name.
                    Comparison::Compatible
                }
            }
            (
                DatabaseLocation::Socket { directory: a, port: ap },
                DatabaseLocation::Socket { directory: b, port: bp },
            ) => {
                if a.is_empty()
                    || b.is_empty()
                    || a == crate::REDACTED_PLACEHOLDER
                    || b == crate::REDACTED_PLACEHOLDER
                    || *ap == 0
                    || *bp == 0
                {
                    different(UnknownIdentity)
                } else if a != b || ap != bp {
                    different(DifferentEndpoint)
                } else if self.database != other.database {
                    different(DifferentDatabase)
                } else {
                    Comparison::Compatible
                }
            }
            _ => different(DifferentEndpoint),
        }
    }
}

pub const MAX_NATIVE_QUALIFIERS: usize = 32;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativeIdentity {
    /// Everybody may read it, and any text can have it. If the server's own name covers values, this only says what it is.
    pub id: String,
    /// The server's own name, if it covers values that a reader may not see. The package of the engine knows which do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub original: Option<OriginalName>,
    pub qualifiers: BTreeMap<String, String>,
}
impl NativeIdentity {
    /// The ID of this name, from what everybody may read of it. Two names that differ only in the withheld part have one.
    pub fn key(&self) -> crate::Result<String> {
        crate::Digest::id(self)
            .map(crate::Digest::into_string)
            .map_err(|_| crate::locate_error!(crate::error_detail::CollectionStop::InvalidPage.error()))
    }

    pub fn new(id: impl Into<String>) -> Self {
        Self { id: id.into(), original: None, qualifiers: BTreeMap::new() }
    }
    /// For a name that covers values. `kind` is all that a reader without the originals learns of it.
    pub fn withheld(kind: impl Into<String>, name: impl Into<String>) -> Self {
        Self { original: Some(OriginalName::new(name)), ..Self::new(kind) }
    }
    /// How the server knows it. Only for the server itself. `None` if a copy withheld it.
    pub fn for_the_server(&self) -> Option<&str> {
        self.original.as_ref().map_or(Some(&self.id), OriginalName::for_the_server)
    }
    /// Only to say whether two have the same name, like [`OriginalName::to_compare`].
    pub fn to_compare(&self) -> &str {
        self.original.as_ref().map_or(&self.id, OriginalName::to_compare)
    }
    pub fn qualified(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.qualifiers.insert(name.into(), value.into());
        self
    }
    pub fn is_valid(&self) -> bool {
        valid_key(&self.id)
            && self.original.as_ref().is_none_or(OriginalName::is_valid)
            && native_properties_valid(&self.qualifiers)
    }
}
pub fn native_properties_valid(properties: &BTreeMap<String, String>) -> bool {
    properties.len() <= MAX_NATIVE_QUALIFIERS
        && properties.iter().all(|(key, value)| valid_key(key) && valid_key(value))
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativeQueryIdentity {
    pub query_id: String,
    pub qualifiers: BTreeMap<String, String>,
}

impl NativeQueryIdentity {
    pub fn statement_counter_key(&self) -> crate::Result<String> {
        self.digest().map(crate::Digest::into_string)
    }

    /// A short name for the same query in the same database.
    pub fn digest(&self) -> crate::Result<crate::Digest> {
        crate::Digest::json(self)
            .map_err(|_| crate::locate_error!(crate::error_detail::CollectionStop::InvalidPage.error()))
    }

    pub fn native(&self) -> NativeIdentity {
        NativeIdentity { qualifiers: self.qualifiers.clone(), ..NativeIdentity::new(self.query_id.clone()) }
    }
    pub fn is_valid(&self) -> bool {
        valid_key(&self.query_id) && native_properties_valid(&self.qualifiers)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativePlanIdentity {
    pub plan_id: String,
    pub query: NativeQueryIdentity,
    pub qualifiers: BTreeMap<String, String>,
}
impl NativePlanIdentity {
    pub fn native(&self) -> NativeIdentity {
        NativeIdentity { qualifiers: self.qualifiers.clone(), ..NativeIdentity::new(self.plan_id.clone()) }
    }
    pub fn is_valid(&self) -> bool {
        valid_key(&self.plan_id) && native_properties_valid(&self.qualifiers) && self.query.is_valid()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum SharedResourceKind {
    Instance,
    Pool,
    Cluster,
    Node,
}

/// The adapter supplies both the resource's native identity and its namespace. A pool name, node number,
/// or process-local identifier alone cannot establish identity across unrelated servers or clusters.
/// Resource incarnation belongs here; counter resets and process/session lifetimes remain measurement evidence.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SharedResourceIdentity {
    pub engine: EngineId,
    pub kind: SharedResourceKind,
    pub namespace: NativeIdentity,
    pub native: NativeIdentity,
}

impl SharedResourceIdentity {
    pub fn is_valid(&self) -> bool {
        self.namespace.is_valid() && self.native.is_valid()
    }

    /// Stable native resource key used in collection receipts and checkpoints.
    pub fn telemetry_id(&self) -> crate::Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(crate::error_detail::CollectionStop::InvalidPage.error()));
        }
        crate::Digest::json(&("shared-resource-v1", self))
            .map(crate::Digest::into_string)
            .map_err(|_| crate::locate_error!(crate::error_detail::CollectionStop::InvalidPage.error()))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativeActivityIdentity {
    pub id: String,
    pub generation: String,
}
/// Bounded native labels such as the active database or statement digest in session context.
pub fn valid_activity_label(value: &str) -> bool {
    const MAX_LABEL_BYTES: usize = 128;
    !value.is_empty() && value.len() <= MAX_LABEL_BYTES && !value.chars().any(char::is_control)
}

impl NativeActivityIdentity {
    pub fn is_valid(&self) -> bool {
        activity_identifier(&self.id) && activity_identifier(&self.generation)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityKey {
    pub session: NativeActivityIdentity,
    pub request: Option<NativeActivityIdentity>,
    /// Idle transactions need their own generation; a session can begin another transaction between polls.
    pub transaction: Option<String>,
}
impl ActivityKey {
    /// A query on a server that lists its queries and no sessions. It stands for its session too.
    pub fn of_a_query(query: NativeActivityIdentity) -> Self {
        Self { session: query.clone(), request: Some(query), transaction: None }
    }

    /// Whether the server lists queries and no sessions, so that the ID is the one of the query.
    pub fn is_a_query(&self) -> bool {
        self.request.as_ref() == Some(&self.session)
    }

    pub fn is_valid(&self) -> bool {
        self.session.is_valid()
            && self.request.as_ref().is_none_or(NativeActivityIdentity::is_valid)
            && self.transaction.as_deref().is_none_or(activity_identifier)
            && (self.request.is_none() || self.transaction.is_none())
    }
}

fn activity_identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.chars().all(|ch| !ch.is_control())
}

/// Frozen saved metadata only. This target establishes no database, replica, session or native member identity.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ConfiguredConnectionIdentity {
    pub id: crate::Digest,
    pub route_revision: crate::Digest,
    pub name: String,
    pub engine: EngineId,
}
impl ConfiguredConnectionIdentity {
    pub fn new(namespace: &str, route_revision: &str, name: &str, engine: EngineId) -> crate::Result<Self> {
        let id = crate::Digest::json(&("configured-collector-connection-v1", namespace, name, &engine))
            .map_err(|_| crate::locate_error!(crate::error_detail::CollectionStop::InvalidPage.error()))?;
        let route_revision = crate::Digest::parse(route_revision)
            .map_err(|_| crate::locate_error!(crate::error_detail::CollectionStop::InvalidPage.error()))?;
        let target = Self { id, route_revision, name: name.into(), engine };
        if namespace.is_empty() || namespace.len() > 128 || !target.is_valid() {
            return Err(crate::locate_error!(crate::error_detail::CollectionStop::InvalidPage.error()));
        }
        Ok(target)
    }

    pub fn is_valid(&self) -> bool {
        !self.name.trim().is_empty() && self.name.len() <= 256 && !self.name.chars().any(char::is_control)
    }
}

/// The same borrowed identity owns comparisons and the persisted database key. A server rename may
/// preserve an incarnation. A file always requires its own endpoint, even if an incarnation was supplied.
#[derive(Serialize, PartialEq, Eq)]
#[serde(untagged)]
enum DatabaseScope<'a> {
    Native { engine: &'a EngineId, incarnation: &'a str },
    Endpoint(&'a DatabaseIdentity),
}

impl<'a> DatabaseScope<'a> {
    fn of(database: &'a DatabaseIdentity) -> Self {
        match database.incarnation.as_deref() {
            Some(incarnation)
                if !incarnation.is_empty() && !matches!(database.location, DatabaseLocation::File { .. }) =>
            {
                Self::Native { engine: &database.engine, incarnation }
            }
            _ => Self::Endpoint(database),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CaptureRevision {
    pub outbox_id: String,
    pub owner_epoch: String,
    pub sequence: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CaptureIdentity {
    pub observation_id: String,
    pub revision: Option<CaptureRevision>,
}

impl CaptureIdentity {
    pub fn is_valid(&self) -> bool {
        valid_key(&self.observation_id)
            && self.revision.as_ref().is_some_and(|revision| {
                valid_key(&revision.outbox_id)
                    && Counter::parse(&revision.owner_epoch).is_ok_and(|value| value.get() > 0)
                    && Counter::parse(&revision.sequence).is_ok_and(|value| value.get() > 0)
            })
    }

    /// A shared copy that refers to a capture and the shared copy of the capture both follow this rule, so the one still
    /// finds the other.
    pub fn hide_secrets(&mut self) {
        let Self { observation_id, revision } = self;
        let outbox = revision.as_mut().map(|CaptureRevision { outbox_id, owner_epoch: _, sequence: _ }| outbox_id);
        crate::hide_secrets(std::iter::once(observation_id).chain(outbox));
    }

    /// The collector's own order, which holds even when the server's clock goes back between two captures. It makes one read
    /// after the other, so the later one also began when the earlier one had ended.
    pub fn was_taken_after(&self, earlier: &Self) -> bool {
        let position = |revision: &CaptureRevision| {
            Some((Counter::parse(&revision.owner_epoch).ok()?.get(), Counter::parse(&revision.sequence).ok()?.get()))
        };
        let (Some(later), Some(earlier)) = (&self.revision, &earlier.revision) else { return false };
        later.outbox_id == earlier.outbox_id
            && position(later).zip(position(earlier)).is_some_and(|(later, earlier)| later > earlier)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ScanReference {
    pub id: Option<String>,
    pub taken_at: String,
    pub database: Option<DatabaseIdentity>,
}

impl ScanReference {
    pub fn of(source: impl Into<Self>) -> Self {
        source.into()
    }

    pub fn dated(taken_at: &str) -> Self {
        Self { id: None, taken_at: taken_at.into(), database: None }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum BaselinePurpose {
    Compilation,
    WorkloadTrend,
    QueryActivity,
    WindowInference,
    IndexAge,
    Escalations,
    Contention,
    Evictions,
    TableGrowth,
    Operations,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct BaselineReference {
    pub purpose: BaselinePurpose,
    pub scan: ScanReference,
    // Only the measurement actually used; index and operational counters never borrow a workload's clock.
    pub measurement: Option<MeasurementContext>,
}

impl BaselineReference {
    /// A reading that names no scan keeps its date.
    pub fn new(purpose: BaselinePurpose, taken_at: &str, scan: Option<&ScanReference>) -> Self {
        let scan = scan.cloned().unwrap_or_else(|| ScanReference::dated(taken_at));
        Self { purpose, scan, measurement: None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_query_that_stands_for_its_session_is_a_query() {
        let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "1".into() };
        let query = ActivityKey::of_a_query(named("query"));
        assert!(query.is_valid() && query.is_a_query());
        for request in [None, Some(named("another"))] {
            assert!(!ActivityKey { request, ..query.clone() }.is_a_query());
        }
    }

    #[test]
    fn capture_identity_requires_positive_canonical_epoch_and_sequence() {
        let mut capture = CaptureIdentity {
            observation_id: "observation".into(),
            revision: Some(CaptureRevision {
                outbox_id: "outbox".into(),
                owner_epoch: "1".into(),
                sequence: u64::MAX.to_string(),
            }),
        };
        assert!(capture.is_valid());
        capture.revision.as_mut().unwrap().sequence = "01".into();
        assert!(!capture.is_valid());
        capture.revision.as_mut().unwrap().sequence = "0".into();
        assert!(!capture.is_valid());
        capture.revision = None;
        assert!(!capture.is_valid());
    }

    #[test]
    fn unstamped_redacted_placeholder_never_claims_same_database() {
        let engine = EngineId::from_static("postgres");
        let a = DatabaseIdentity::server(engine.clone(), "orders", crate::REDACTED_PLACEHOLDER, 1, None);
        let b = DatabaseIdentity::server(engine.clone(), "orders", crate::REDACTED_PLACEHOLDER, 1, None);
        assert_eq!(a.comparison(&b), Comparison::Incompatible(ComparisonReason::UnknownIdentity));

        let file = DatabaseIdentity::file(engine.clone(), "orders", crate::REDACTED_PLACEHOLDER.into());
        assert_eq!(file.comparison(&file), Comparison::Incompatible(ComparisonReason::UnknownIdentity));

        let mut stamped = DatabaseIdentity::server(engine, "orders", &format!("redacted-{}", "a".repeat(64)), 1, None);
        stamped.incarnation = Some(crate::REDACTED_PLACEHOLDER.into());
        assert_eq!(stamped.comparison(&stamped), Comparison::Incompatible(ComparisonReason::UnknownIdentity));
    }

    #[test]
    fn native_identity_is_canonical_but_its_qualifiers_are_not_interpreted() {
        let a = NativeIdentity::new("opaque").qualified("userid", "17").qualified("dbid", "42");
        let b = NativeIdentity::new("opaque").qualified("dbid", "42").qualified("userid", "17");
        assert_eq!(serde_json::to_vec(&a).unwrap(), serde_json::to_vec(&b).unwrap());
        assert!(a.is_valid());
        assert!(!a.qualified("dbid", "").is_valid());
        assert!(!NativeIdentity::new("id").qualified("bad\nname", "value").is_valid());
    }
}
