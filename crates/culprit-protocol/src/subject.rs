//! Portable scope and acquisition clocks. Native receipt interpretation stays with the producer.

use std::time::SystemTime;

use culprit_model::{
    EngineId, Error, ErrorCode, MeasurementScope, Result, ServerInfo,
    coverage::HiddenStart,
    identity::{ConfiguredConnectionIdentity, DatabaseIdentity, SharedResourceIdentity, SharedResourceKind},
    parse_utc_instant, t,
    time::{Comparison, ComparisonReason},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{TelemetryStream, collector_fleet::MissingIdentity, invalid_page, valid_key};

/// Stable namespace for a retained source, shared by exported captures and replay.
pub const CAPTURE_SCOPE_DOMAIN: &str = "outbox-source-v1";
pub const READABLE_SECONDARY_RECOVERY_SOURCE: &str = "readable-secondary-recovery";
pub const MAX_FOCUSED_LOCK_SNAPSHOT_ROWS: u32 = 512;
pub const MAX_NATIVE_RELATION_LOCK_MODES: usize = 16;
pub const MAX_BLOCKING_LOOKUPS: u32 = 64;
pub const MAX_BLOCKING_PARTICIPANTS: u32 = MAX_BLOCKING_LOOKUPS + 1;
pub const MAX_FOCUSED_REQUEST_OBSERVATIONS: usize = 1;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum CollectionSubject {
    Database,
    Shared { resource: SharedResourceIdentity },
    ConfiguredConnection { connection: ConfiguredConnectionIdentity },
}

impl CollectionSubject {
    /// Whether a read of this subject looks where a poll of this target did: in the same database, or on the same server.
    pub fn is_where(&self, polled: &CollectionTarget) -> bool {
        match (polled, self) {
            (CollectionTarget::Database(_), Self::Database) => true,
            (CollectionTarget::Shared(server), Self::Shared { resource }) => server == resource,
            _ => false,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if let Self::Shared { resource } = self
            && !resource.is_valid()
        {
            return Err(Error::invalid(t!("collection.invalid_subject")));
        }
        if let Self::ConfiguredConnection { connection } = self
            && !connection.is_valid()
        {
            return Err(Error::invalid(t!("collection.invalid_subject")));
        }
        Ok(())
    }

    pub fn accepts(&self, actual: &CollectionTarget) -> bool {
        match (self, actual) {
            (Self::Database, CollectionTarget::Database(database)) => !database.database.trim().is_empty(),
            (Self::Shared { resource }, CollectionTarget::Shared(actual)) => {
                resource.is_valid() && actual.is_valid() && resource == actual
            }
            (Self::ConfiguredConnection { connection }, CollectionTarget::ConfiguredConnection(actual)) => {
                connection == actual
            }
            _ => false,
        }
    }

    pub fn require_database(&self) -> Result<()> {
        match self {
            Self::Database => Ok(()),
            Self::Shared { .. } | Self::ConfiguredConnection { .. } => {
                Err(Error::new(ErrorCode::Unsupported, t!("collection.unsupported")))
            }
        }
    }

    /// Shared ownership is independent of the chosen connection alias. A database route is resolved by its adapter.
    pub fn assignment_key(&self, connection: &str) -> Result<String> {
        self.validate()?;
        match self {
            Self::Database => crate::capture_digest(&("database-route", connection)),
            Self::Shared { resource } => resource.telemetry_id(),
            Self::ConfiguredConnection { connection } => Ok(connection.id.as_str().to_owned()),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "scope", content = "identity", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum CollectionTarget {
    Database(DatabaseIdentity),
    Shared(SharedResourceIdentity),
    ConfiguredConnection(ConfiguredConnectionIdentity),
}

impl CollectionTarget {
    pub fn measurement_scope(&self) -> MeasurementScope {
        match self {
            Self::Database(_) => MeasurementScope::Database,
            Self::ConfiguredConnection(_) => MeasurementScope::Unknown,
            Self::Shared(resource) => match resource.kind {
                SharedResourceKind::Instance => MeasurementScope::Server,
                SharedResourceKind::Pool => MeasurementScope::Pool,
                SharedResourceKind::Cluster => MeasurementScope::Cluster,
                SharedResourceKind::Node => MeasurementScope::Node,
            },
        }
    }

    pub fn engine(&self) -> EngineId {
        match self {
            Self::Database(database) => database.engine.clone(),
            Self::Shared(resource) => resource.engine.clone(),
            Self::ConfiguredConnection(connection) => connection.engine.clone(),
        }
    }

    /// What an operator calls it. This isn't unique, so it never identifies the target.
    pub fn name(&self) -> &str {
        match self {
            Self::Database(database) => &database.database,
            Self::Shared(resource) => &resource.native.id,
            Self::ConfiguredConnection(connection) => &connection.name,
        }
    }

    pub fn database(&self) -> Option<&DatabaseIdentity> {
        match self {
            Self::Database(database) => Some(database),
            Self::Shared(_) | Self::ConfiguredConnection(_) => None,
        }
    }

    pub fn shared(&self) -> Option<&SharedResourceIdentity> {
        match self {
            Self::Shared(resource) => Some(resource),
            Self::Database(_) | Self::ConfiguredConnection(_) => None,
        }
    }

    /// Compare qualified owners, allowing a server rename when the engine retains
    /// the same native database incarnation. Missing identities never establish equality.
    pub fn same_resource(&self, other: &Self) -> bool {
        if !self.is_valid() || !other.is_valid() {
            return false;
        }
        match (self, other) {
            (Self::Database(left), Self::Database(right)) => left.same_telemetry_resource(right),
            (Self::Shared(left), Self::Shared(right)) => left == right,
            (Self::ConfiguredConnection(left), Self::ConfiguredConnection(right)) => {
                left.engine == right.engine && left.id == right.id
            }
            _ => false,
        }
    }

    /// Compare the database that a read names with the one that a scan is about. An unknown identity establishes
    /// neither whose read it is nor that it goes on from an earlier one. A read that stands on its own needs no scan.
    pub fn compare_with_scan(&self, server: &ServerInfo, identity: Option<&DatabaseIdentity>) -> Comparison {
        if self.engine() != server.engine {
            return Comparison::Incompatible(ComparisonReason::DifferentEngine);
        }
        let Some(database) = self.database() else {
            return Comparison::Incompatible(ComparisonReason::UnknownIdentity);
        };
        if database.database != server.database {
            return Comparison::Incompatible(ComparisonReason::DifferentDatabase);
        }
        identity
            .map_or(Comparison::Incompatible(ComparisonReason::UnknownIdentity), |scanned| scanned.comparison(database))
    }

    /// Is this the database that a scan is about, by the identity that the server itself gave it? It can have another
    /// address or a new name. An unknown identity never establishes a match. Whoever owns the read checks its rows.
    pub fn is_scanned_database(&self, server: &ServerInfo, identity: Option<&DatabaseIdentity>) -> bool {
        let known = |database: &DatabaseIdentity| {
            database.incarnation.as_deref().is_some_and(|incarnation| !incarnation.trim().is_empty())
        };
        let (Some(original), Some(scanned)) = (self.database(), identity) else {
            return false;
        };
        scanned.engine == server.engine
            && scanned.database == server.database
            && original.engine == scanned.engine
            && !scanned.database.trim().is_empty()
            && known(original)
            && known(scanned)
            && matches!((original.telemetry_id(), scanned.telemetry_id()), (Ok(one), Ok(other)) if one == other)
    }

    /// The canonical target key used in immutable records and checkpoint indexes.
    pub fn scoped_id(&self, domain: &str, source: &str, identity: &impl Serialize) -> Result<String> {
        crate::capture_digest(&(domain, self.telemetry_id()?, source, identity))
    }

    pub fn telemetry_id(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(invalid_page());
        }
        match self {
            Self::Database(database) => database_resource_id(database),
            Self::Shared(resource) => resource.telemetry_id(),
            Self::ConfiguredConnection(connection) => Ok(connection.id.as_str().to_owned()),
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Database(database) => !database.database.trim().is_empty(),
            Self::Shared(resource) => resource.is_valid(),
            Self::ConfiguredConnection(connection) => connection.is_valid(),
        }
    }
}

/// Stable database resource key over the original native identity or the configured endpoint.
pub fn database_resource_id(database: &DatabaseIdentity) -> Result<String> {
    database.telemetry_id()
}

impl From<DatabaseIdentity> for CollectionTarget {
    fn from(database: DatabaseIdentity) -> Self {
        Self::Database(database)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[expect(clippy::large_enum_variant, reason = "a capture has one")]
pub enum SourcePartition {
    /// The source-owned target namespace. This does not establish a physical compute member.
    Target,
    InstanceLocal {
        member: Option<SharedResourceIdentity>,
        /// A source-owned native generation, separate from replica role and collector ownership epochs.
        epoch: Option<String>,
    },
}

impl SourcePartition {
    /// Select the latest complete observation for a member across native restarts. The logical capture
    /// name can differ from the registered read key. Record identity below retains the original epoch.
    pub fn logical_source_id(&self, target: &CollectionTarget, capture_source: &str) -> Result<String> {
        if !self.is_valid_for(target) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        match self {
            Self::Target => target.scoped_id("logical-source-v1", capture_source, &()),
            Self::InstanceLocal { member, .. } => {
                target.scoped_id("logical-source-v1", capture_source, &("instance-local", member))
            }
        }
    }

    pub fn scoped_id(
        &self,
        domain: &str,
        target: &CollectionTarget,
        source: &str,
        identity: &impl Serialize,
    ) -> Result<String> {
        if !self.is_valid_for(target) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        match self {
            Self::Target => target.scoped_id(domain, source, identity),
            partition => target.scoped_id(domain, source, &(partition, identity)),
        }
    }

    /// Whether this names one run of something that `database` shares with others.
    pub fn is_a_process_of(&self, database: &CollectionTarget) -> bool {
        let Self::InstanceLocal { member: Some(member), epoch: Some(_) } = self else { return false };
        member.engine == database.engine()
            && member.kind != SharedResourceKind::Node
            && database.database().is_some()
            && self.is_valid_for(&CollectionTarget::Shared(member.clone()))
    }

    pub fn qualifies_database(&self, database: &DatabaseIdentity) -> bool {
        self.is_qualified_for(&CollectionTarget::Database(database.clone()))
    }

    /// Whether two reads with this identity are certainly of one database. A name alone isn't enough, because a database
    /// can be dropped and created again under the same name.
    pub fn identifies_database(&self, target: &CollectionTarget) -> bool {
        target.database().is_some_and(|database| {
            self.qualifies_database(database)
                && (database.incarnation.is_some()
                    || matches!(self, Self::InstanceLocal { member: Some(_), epoch: Some(_) }))
        })
    }

    /// Native interval discovery uses the same database, source and partition namespace as the retained capture.
    pub fn captured_interval(
        &self,
        database: &DatabaseIdentity,
        source: &str,
        interval: &culprit_model::TelemetryInterval,
    ) -> Result<crate::CapturedRange> {
        let target = CollectionTarget::Database(database.clone());
        if !self.is_qualified_for(&target) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(crate::CapturedRange {
            scope_id: self.scoped_id(CAPTURE_SCOPE_DOMAIN, &target, source, &())?,
            range: crate::TelemetryRange::NativeInterval { interval: interval.clone() }.canonical()?,
        })
    }

    pub fn is_valid_for(&self, target: &CollectionTarget) -> bool {
        target.is_valid()
            && self.has_valid_shape()
            && match self {
                Self::Target => true,
                Self::InstanceLocal { member, .. } => {
                    !matches!(target, CollectionTarget::ConfiguredConnection(_))
                        && member.as_ref().is_none_or(|member| match member.kind {
                            // A pool is a process only for what it owns. It never stands in for a database's server.
                            SharedResourceKind::Pool => {
                                matches!(target, CollectionTarget::Shared(owner) if owner == member)
                            }
                            _ => member.engine == target.engine(),
                        })
                }
            }
    }

    pub fn has_valid_shape(&self) -> bool {
        match self {
            Self::Target => true,
            Self::InstanceLocal { member, epoch } => {
                member.as_ref().is_none_or(|member| member.is_valid() && member.kind != SharedResourceKind::Cluster)
                    && epoch.as_deref().is_none_or(valid_key)
            }
        }
    }

    /// An admitted resource and a qualified partition are both needed for native reads.
    pub fn is_qualified_for(&self, target: &CollectionTarget) -> bool {
        !matches!(target, CollectionTarget::ConfiguredConnection(_)) && self.is_valid_for(target) && self.is_qualified()
    }

    /// The process that was read, if the source names it.
    pub fn member(&self) -> Option<&SharedResourceIdentity> {
        match self {
            Self::Target => None,
            Self::InstanceLocal { member, .. } => member.as_ref(),
        }
    }

    /// The one part that the server didn't say about itself. `None` if it said both, or if it said neither: then nothing
    /// is left that could prove who answered.
    pub fn hidden_part(&self) -> Option<MissingIdentity> {
        match self {
            Self::InstanceLocal { member: Some(_), epoch: None }
            | Self::InstanceLocal { member: None, epoch: Some(_) } => self.missing_part(),
            Self::Target | Self::InstanceLocal { .. } => None,
        }
    }

    /// Whether an event with its own time is known by this. It needs the member that had it, and not the run of its server.
    pub fn places_events(&self) -> bool {
        self.is_qualified() || self.hidden_part() == Some(MissingIdentity::Epoch)
    }

    /// Whether it's known whose tables and settings this is about. A database with an incarnation keeps them when its server
    /// starts again. So a copy that names itself doesn't have to say since when it runs. An engine only gives an incarnation
    /// that stays for the whole life of the database, and the target also has the address. So a restored database on another
    /// server is another target, even if it got the same one.
    pub fn places_database(&self, target: &CollectionTarget) -> bool {
        let has_its_own_id = || target.database().is_some_and(|database| database.incarnation.is_some());
        self.is_qualified() || self.hidden_part() == Some(MissingIdentity::Epoch) && has_its_own_id()
    }

    /// Whether somebody can find a row of this stream again. Those of a history are known by the server that they are from.
    /// The others belong to their capture.
    pub fn identifies_rows_of(&self, target: &CollectionTarget, stream: TelemetryStream) -> bool {
        let is_known = match stream {
            TelemetryStream::DeadlockEvents => self.places_events(),
            TelemetryStream::QueryDefinitions
            | TelemetryStream::PlanDefinitions
            | TelemetryStream::QueryRuntime
            | TelemetryStream::QueryWaits
            | TelemetryStream::ResourceSamples => self.is_qualified(),
            _ => return true,
        };
        is_known && !matches!(target, CollectionTarget::ConfiguredConnection(_))
    }

    /// What a question about one native process lacks here. A target namespace never names a process.
    pub fn missing_part(&self) -> Option<MissingIdentity> {
        match self {
            Self::Target | Self::InstanceLocal { member: None, .. } => Some(MissingIdentity::Member),
            Self::InstanceLocal { epoch: None, .. } => Some(MissingIdentity::Epoch),
            Self::InstanceLocal { .. } => None,
        }
    }

    /// The part without which a session can't be followed from one poll to the next.
    pub fn continuity_gap(&self) -> Option<MissingIdentity> {
        if self.is_qualified() { None } else { self.missing_part() }
    }

    /// Only a declared target namespace or a known member and native generation can establish continuity.
    pub fn is_qualified(&self) -> bool {
        match self {
            Self::Target => true,
            Self::InstanceLocal { member, epoch } => member.is_some() && epoch.is_some(),
        }
    }

    /// Whether somebody can tell that the next read of this source sees the same sessions. Either the source says who it is
    /// and since when it runs. Or it hides that time, and its engine says that a session is known without it.
    pub fn can_be_followed(&self, hidden_start: Option<&HiddenStart>) -> bool {
        self.is_qualified() || self.is_known_without_its_start(hidden_start)
    }

    /// The same for a read of the running server. A database says who it is without saying which run of a server has it, so
    /// the read has to name that run itself.
    pub fn names_a_run(&self, epoch: Option<&str>, hidden_start: Option<&HiddenStart>) -> bool {
        self.is_qualified() && epoch.is_some() || self.is_known_without_its_start(hidden_start)
    }

    fn is_known_without_its_start(&self, hidden_start: Option<&HiddenStart>) -> bool {
        self.member().is_some() && hidden_start.is_some()
    }

    /// A native restart remains the same member; two unidentified members never establish equality.
    pub fn same_member(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Target, Self::Target) => true,
            (Self::InstanceLocal { member: Some(left), .. }, Self::InstanceLocal { member: Some(right), .. }) => {
                left.is_valid() && right.is_valid() && left == right
            }
            _ => false,
        }
    }

    /// Only the exact native member can authenticate its generation. Database and
    /// instance captures may name the same member without sharing an epoch.
    pub fn epoch_for_member(&self, owner: &SharedResourceIdentity) -> Option<&str> {
        match self {
            Self::InstanceLocal { member: Some(member), epoch: Some(epoch) }
                if member == owner && self.has_valid_shape() =>
            {
                Some(epoch)
            }
            _ => None,
        }
    }

    pub fn native_epoch(&self) -> Option<&str> {
        match self {
            Self::Target => None,
            Self::InstanceLocal { epoch, .. } => epoch.as_deref(),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct NativeReadContext {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    /// Bounds of the retained native observations. They are not counter lifetimes or acquisition-cost measurements.
    pub observed_from: String,
    pub observed_until: String,
    /// Native updateability observed on this connection. It grants no permission to execute a change.
    pub database_writable: Option<bool>,
}

impl NativeReadContext {
    pub fn read_times(&self) -> Result<(culprit_model::UtcInstant, culprit_model::UtcInstant)> {
        let time = culprit_model::UtcInstant::parse;
        Ok((time(&self.observed_from)?, time(&self.observed_until)?))
    }

    /// Where a section comes from when it explains one original read. A scan puts its own origin there.
    pub fn section_origin(&self) -> Result<culprit_model::SectionProvenance> {
        Ok(culprit_model::SectionProvenance {
            engine: self.target.engine(),
            scan_id: None,
            database: self.target.database().cloned(),
            taken_at: culprit_model::UtcInstant::parse(&self.observed_until)?,
        })
    }

    /// Exact known owner/updateability and ordered native observation bounds. Matching endpoints do not prove that the
    /// process, role or participant remained continuously unchanged between those observations.
    pub fn matches_earlier_scope(&self, original: &Self) -> bool {
        original.missing_part().is_none() && self.follows(original)
    }

    /// Like [`Self::matches_earlier_scope`], but two reads of a database that both don't know the role match too. The
    /// caller knows whether its servers have one.
    pub fn follows(&self, original: &Self) -> bool {
        self.same_owner_and_role(original) && ordered_bounds(&original.observed_until, &self.observed_from)
    }

    /// Confirm one already-acquired read owner while preserving its original start. This is neither data
    /// namespace qualification nor permission to run a source question on that member.
    pub fn completes_read(&self, original: &Self) -> bool {
        original.database_writable.is_some() && self.ends_read(original)
    }

    /// Like [`Self::completes_read`], but two reads that both don't know the role match too. The caller knows whether the
    /// server has one.
    pub(crate) fn ends_read(&self, original: &Self) -> bool {
        self.same_owner_and_role(original) && self.preserves_read_window(original)
    }

    /// The caller checks owner continuity under its own logical, local or shared authority.
    pub(crate) fn preserves_read_window(&self, original: &Self) -> bool {
        same_time(&self.observed_from, &original.observed_from)
            && ordered_bounds(&original.observed_until, &self.observed_until)
    }

    /// Like [`Self::matches_earlier_scope`], for rows that the database itself keeps, such as the history of its queries.
    /// Counters start again with their server, so they need the other one.
    pub fn follows_database_read(&self, original: &Self) -> bool {
        self.same_database_and_role(original) && ordered_bounds(&original.observed_until, &self.observed_from)
    }

    /// Like [`Self::completes_read`], for rows that the database itself keeps.
    pub fn completes_database_read(&self, original: &Self) -> bool {
        self.same_database_and_role(original) && self.preserves_read_window(original)
    }

    fn same_database_and_role(&self, original: &Self) -> bool {
        self.names_its_database()
            && original.names_its_database()
            && self.target == original.target
            && self.partition == original.partition
            && self.database_writable.is_some()
            && self.database_writable == original.database_writable
    }

    fn same_owner_and_role(&self, original: &Self) -> bool {
        self.has_qualified_local_owner()
            && original.has_qualified_local_owner()
            && self.target == original.target
            && self.partition == original.partition
            && self.database_writable == original.database_writable
    }

    pub fn is_valid(&self) -> bool {
        self.target.is_valid()
            && !matches!(self.target, CollectionTarget::ConfiguredConnection(_))
            && self.partition.is_valid_for(&self.target)
            && ordered_bounds(&self.observed_from, &self.observed_until)
    }

    /// A shared resource has no role of its own.
    pub fn missing_part(&self) -> Option<MissingIdentity> {
        self.partition.missing_part().or_else(|| self.missing_role())
    }

    pub(crate) fn missing_role(&self) -> Option<MissingIdentity> {
        (self.database_writable.is_none() && self.target.database().is_some()).then_some(MissingIdentity::Role)
    }

    pub fn has_qualified_local_owner(&self) -> bool {
        self.is_valid()
            && matches!(self.partition, SourcePartition::InstanceLocal { .. })
            && self.partition.is_qualified()
    }

    /// Whether a question can go to the server of this read: it says which one it is, in which role, and when it was started
    /// or that it hides that. What an answer has to show then depends on the question. The servers of an engine in which
    /// every node writes have no role, and only the engine itself knows whether its own `have_role`.
    pub fn can_be_asked(&self, have_role: bool, hidden_start: Option<&HiddenStart>) -> bool {
        self.is_valid()
            && (!have_role || self.missing_role().is_none())
            && matches!(self.partition, SourcePartition::InstanceLocal { .. })
            && self.partition.can_be_followed(hidden_start)
    }

    /// The read says which server it came from. Maybe it hides since when that runs. The answer to a question has already
    /// shown then that it can do without that.
    pub fn has_local_owner(&self) -> bool {
        self.is_valid()
            && matches!(self.partition, SourcePartition::InstanceLocal { .. })
            && self.partition.places_events()
    }

    /// The read came from an instance that is known, not only from a member of some shared resource.
    pub fn names_its_instance(&self) -> bool {
        self.has_qualified_local_owner()
            && matches!(&self.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
                if member.kind == SharedResourceKind::Instance)
    }

    /// The read says which server ran it, and in which role. A server that `has_role` is an instance, and it can hold a
    /// copy that nobody may write to. Otherwise it's a node of a cluster in which every node writes.
    pub fn names_its_server(&self, has_role: bool) -> bool {
        let expected = if has_role { SharedResourceKind::Instance } else { SharedResourceKind::Node };
        self.has_qualified_local_owner()
            && self.database_writable.is_some() == has_role
            && matches!(&self.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
                if member.kind == expected)
    }

    /// A service that hides its instances. The database is known by its own incarnation.
    pub fn names_only_its_database(&self) -> bool {
        self.is_valid()
            && self.partition == SourcePartition::Target
            && self.target.database().is_some_and(|database| database.incarnation.is_some())
    }

    /// Enough for rows that the database itself keeps: the server that has it names itself, or the database is known by its
    /// own incarnation. Then a copy has to say which one it is, but not since when it runs.
    pub fn names_its_database(&self) -> bool {
        self.target.database().is_some()
            && (self.partition != SourcePartition::Target || self.names_only_its_database())
            && self.is_valid()
            && self.partition.places_database(&self.target)
    }

    /// Exact source-owned local database/member/generation, without requiring a globally portable namespace.
    /// The authenticated source owns the native epoch (including local recovery identity where needed).
    /// This proves neither role continuity, historical execution ownership nor authority for a new action.
    pub fn same_local_database_owner(&self, other: &Self) -> bool {
        self.has_qualified_local_owner()
            && other.has_qualified_local_owner()
            && self.target.database().is_some()
            && self.target == other.target
            && self.partition == other.partition
    }

    /// Bind a point to this original native instance, epoch and read interval. Endpoint agreement does not
    /// establish continuous ownership or capacity between reads.
    pub fn contains_instance_point(&self, engine: EngineId, instance_id: &str, epoch: &str, observed_at: &str) -> bool {
        let CollectionTarget::Shared(owner) = &self.target else {
            return false;
        };
        self.partition.epoch_for_member(owner) == Some(epoch)
            && owner.engine == engine
            && owner.kind == SharedResourceKind::Instance
            && owner.telemetry_id().is_ok_and(|original| original == instance_id)
            && culprit_model::time::ObservationBounds::new(&self.observed_from, &self.observed_until)
                .is_some_and(|bounds| bounds.contains(observed_at))
    }

    /// Cache identity for one observed native request; it grants neither admission nor incident attribution.
    pub fn request_key(
        &self,
        actor: &culprit_model::identity::ActivityKey,
        statement: &culprit_model::identity::NativeIdentity,
    ) -> Option<String> {
        if !self.has_qualified_local_owner() || !actor.is_valid() || actor.request.is_none() || !statement.is_valid() {
            return None;
        }
        culprit_model::Digest::json(&(
            self.target.telemetry_id().ok()?,
            &self.partition,
            self.database_writable,
            actor,
            statement,
        ))
        .ok()
        .map(culprit_model::Digest::into_string)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum ObservationReadContext {
    /// The original source descriptor supplies these native read bounds and its independent scope proof.
    Native { context: Box<NativeReadContext> },
    /// Collector-clock read bounds do not establish native event time, member continuity or connection shutdown.
    Collector { observed_from: String, observed_until: String },
}

impl ObservationReadContext {
    pub fn collector(from: SystemTime, until: SystemTime) -> Result<Self> {
        let context = Self::Collector { observed_from: collector_time(from)?, observed_until: collector_time(until)? };
        context.is_valid().then_some(context).ok_or_else(|| culprit_model::locate_error!(invalid_page()))
    }

    pub fn bounds(&self) -> (&str, &str) {
        match self {
            Self::Native { context } => (&context.observed_from, &context.observed_until),
            Self::Collector { observed_from, observed_until } => (observed_from, observed_until),
        }
    }

    pub fn native(&self) -> Option<&NativeReadContext> {
        match self {
            Self::Native { context } => Some(context),
            Self::Collector { .. } => None,
        }
    }

    pub fn is_valid(&self) -> bool {
        let (from, until) = self.bounds();
        ordered_bounds(from, until) && self.native().is_none_or(NativeReadContext::is_valid)
    }
}

fn collector_time(value: SystemTime) -> Result<String> {
    let elapsed =
        value.duration_since(SystemTime::UNIX_EPOCH).map_err(|_| culprit_model::locate_error!(invalid_page()))?;
    let seconds = i64::try_from(elapsed.as_secs()).map_err(|_| culprit_model::locate_error!(invalid_page()))?;
    let value = chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, elapsed.subsec_nanos())
        .ok_or_else(|| culprit_model::locate_error!(invalid_page()))?;
    Ok(value.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}

fn ordered_bounds(from: &str, until: &str) -> bool {
    culprit_model::time::ObservationBounds::new(from, until).is_some()
}

pub(crate) fn same_time(first: &str, second: &str) -> bool {
    matches!((parse_utc_instant(first), parse_utc_instant(second)), (Ok(first), Ok(second)) if first == second)
}

pub fn scoped_id(domain: &str, database: &DatabaseIdentity, source: &str, identity: &impl Serialize) -> Result<String> {
    database.scoped_id(domain, source, identity)
}

pub const MAX_RESOURCE_COLLECTIONS: usize = 32;
pub const MAX_DISCOVERED_RESOURCES: usize = 128;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct ResourceDiscoveryRequest {
    pub kind: SharedResourceKind,
    pub budget: crate::CollectionBudget,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(rename = "CollectionResourceFields", export_to = "protocol/")]
pub struct CollectionResource<C> {
    pub identity: SharedResourceIdentity,
    /// The adapter advertises native routes, independently of the connection used for future captures.
    pub collections: Vec<C>,
    pub observed_at: String,
}

impl<C: PartialEq> CollectionResource<C> {
    pub fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && culprit_model::time::canonical_time(&self.observed_at).is_ok()
            && !self.collections.is_empty()
            && self.collections.len() <= MAX_RESOURCE_COLLECTIONS
            && self
                .collections
                .iter()
                .enumerate()
                .all(|(index, collection)| !self.collections[..index].contains(collection))
    }
}

impl ResourceDiscoveryRequest {
    pub fn validate_result<C: PartialEq + Serialize>(&self, resources: &[CollectionResource<C>]) -> Result<()> {
        self.budget.validate()?;
        let mut seen = std::collections::BTreeSet::new();
        if resources.len() > MAX_DISCOVERED_RESOURCES
            || resources.len() > self.budget.page_rows as usize
            || resources.iter().any(|resource| {
                !resource.is_valid()
                    || resource.identity.kind != self.kind
                    || !resource.identity.telemetry_id().is_ok_and(|id| seen.insert(id))
            })
            || !serde_json::to_vec(resources).is_ok_and(|bytes| bytes.len() <= self.budget.page_bytes as usize)
        {
            return Err(culprit_model::locate_error!(crate::CollectionStop::InvalidPage.error()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

/// The role an original point can play when enriching a retained observation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RetainedPointFamily {
    Commit,
    ReplicationGroup,
    TransactionMetadata,
    Statement,
}
