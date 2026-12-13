//! Selected-database catalog facts retain their native clock and scope independently of current scan ownership.
use culprit_model::{Error, Result, StateSourceCoverage, plan::digest, time::ObservationBounds};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, ObservationReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.database_properties.title"));

pub const DATABASE_PROPERTIES_SOURCE: &str = "database-properties";
const MAX_NATIVE_TEXT_BYTES: usize = 512;
mod replica_role;
mod report;
pub use replica_role::{MssqlDatabaseReplicaRole, MssqlDatabaseReplicaRoleSource, MssqlDatabaseReplicaRoleUnavailable};
pub use report::{DatabasePropertiesReport, DatabasePropertyField, explain, missing_original};

/// Independent observations from the database property and session encryption reads.
pub struct DatabasePosture {
    pub unencrypted_sessions: Option<u64>,
    pub last_integrity_check_days: Option<f64>,
}

impl DatabasePosture {
    pub fn observed(unencrypted_sessions: Option<u64>, last_integrity_check_days: Option<f64>) -> Option<Self> {
        (unencrypted_sessions.is_some() || last_integrity_check_days.is_some())
            .then_some(Self { unencrypted_sessions, last_integrity_check_days })
    }
}

/// A source code is independent from its native display description. Descriptions drive no interpretation.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct DatabasePropertyCode {
    pub code: Option<u8>,
    pub description: Option<String>,
}
impl DatabasePropertyCode {
    fn is_valid(&self) -> bool {
        self.description.as_deref().is_none_or(valid_native_text)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DatabasePropertyCodeKind {
    CatalogState,
    UserAccess,
    SnapshotIsolation,
    PageVerify,
    RecoveryModel,
    DelayedDurability,
    Containment,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DatabasePropertyState {
    Online,
    Restoring,
    Recovering,
    RecoveryPending,
    Suspect,
    Emergency,
    Offline,
    Copying,
    OfflineSecondary,
    MultiUser,
    SingleUser,
    RestrictedUser,
    Off,
    On,
    TransitionToOff,
    TransitionToOn,
    NoVerification,
    TornPageDetection,
    Checksum,
    FullRecovery,
    BulkLoggedRecovery,
    SimpleRecovery,
    Allowed,
    Forced,
    NoContainment,
    PartialContainment,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID, validate = Self::validate_admission)]
pub struct DatabasePropertiesObservation {
    pub database: String,
    /// Original connected DB_ID()/DMV namespace, not an incarnation or a replica identity.
    pub native_database_id: String,
    /// The original sys.databases row's ID. Azure catalog IDs can differ from DB_ID()/DMV IDs.
    pub catalog_database_id: String,
    /// Native sys.databases.create_date: created or renamed, without an established UTC offset.
    #[serde(deserialize_with = "Option::deserialize")]
    pub catalog_created_without_offset: Option<String>,
    /// An independent native local-AG point, never a geo/distributed-primary or updateability verdict.
    #[serde(deserialize_with = "Option::deserialize")]
    pub local_replica_role: Option<MssqlDatabaseReplicaRole>,
    pub observed_at: String,
    pub catalog_state: DatabasePropertyCode,
    pub user_access: DatabasePropertyCode,
    /// Native DATABASEPROPERTYEX Updateability, from this same selected-database read.
    pub updateability: Option<String>,
    pub catalog_read_only: Option<bool>,
    /// Native catalog flag: read-only for log restore; it does not establish a current replica role.
    #[serde(deserialize_with = "Option::deserialize")]
    pub in_standby: Option<bool>,
    pub collation: Option<String>,
    pub compatibility_level: Option<u8>,
    pub snapshot_isolation: DatabasePropertyCode,
    pub read_committed_snapshot: Option<bool>,
    /// Native AUTO_SHRINK configuration, not evidence of a shrink operation or its resource contribution.
    #[serde(deserialize_with = "Option::deserialize")]
    pub auto_shrink: Option<bool>,
    pub auto_create_statistics: Option<bool>,
    pub auto_update_statistics: Option<bool>,
    pub auto_update_statistics_async: Option<bool>,
    pub forced_parameterization: Option<bool>,
    /// The native catalog enablement flag, not Query Store's actual/desired capture mode or retention.
    pub query_store_enabled: Option<bool>,
    /// Native Service Broker enablement only; not evidence of message delivery, queue progress or health.
    #[serde(deserialize_with = "Option::deserialize")]
    pub broker_enabled: Option<bool>,
    pub page_verify: DatabasePropertyCode,
    pub recovery_model: DatabasePropertyCode,
    /// Native configured delayed durability, not proof of an individual transaction's durability.
    pub delayed_durability: DatabasePropertyCode,
    /// Native containment code/description; current catalog configuration is not an authentication verdict.
    pub containment: DatabasePropertyCode,
    /// Native feature/replication catalog flags only. They do not prove encryption completion, active
    /// replication/change processing, availability-group role or persistent-version-store usage.
    #[serde(deserialize_with = "Option::deserialize")]
    pub encrypted: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub ledger_enabled: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub change_feed_enabled: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub published: Option<bool>,
    /// Native is_subscribed is documented as unused and always zero; it does not identify subscribers.
    #[serde(deserialize_with = "Option::deserialize")]
    pub subscribed: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub merge_published: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub distributor: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub accelerated_recovery_enabled: Option<bool>,
    pub target_recovery_time_seconds: Option<u32>,
    /// Native DATABASEPROPERTYEX LastGoodCheckDbTime datetime, without an established offset.
    /// The 1900 sentinel remains original data. Availability groups report the primary's successful check.
    pub last_good_checkdb_without_offset: Option<String>,
}
impl DatabasePropertiesObservation {
    fn validate_admission(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn is_valid(&self) -> bool {
        valid_native_text(&self.database)
            && canonical_positive(&self.native_database_id)
            && self.native_database_id.parse::<i32>().is_ok()
            && canonical_positive(&self.catalog_database_id)
            && self.catalog_database_id.parse::<i32>().is_ok()
            && self
                .catalog_created_without_offset
                .as_deref()
                .is_none_or(|value| crate::sql_time::catalog_clock_is_checkdb_sentinel(value).is_some())
            && self.local_replica_role.as_ref().is_none_or(|role| role.is_valid_for(self))
            && self.observed_at.len() <= 64
            && ObservationBounds::new(&self.observed_at, &self.observed_at).is_some()
            && [
                &self.catalog_state,
                &self.user_access,
                &self.snapshot_isolation,
                &self.page_verify,
                &self.recovery_model,
                &self.delayed_durability,
                &self.containment,
            ]
            .into_iter()
            .all(|value| value.is_valid())
            && self.updateability.as_deref().is_none_or(valid_native_text)
            && self.collation.as_deref().is_none_or(valid_native_text)
            && self.target_recovery_time_seconds.is_none_or(|value| i32::try_from(value).is_ok())
            && self
                .last_good_checkdb_without_offset
                .as_deref()
                .is_none_or(|value| crate::sql_time::catalog_clock_is_checkdb_sentinel(value).is_some())
    }

    /// Earliest original native point in this one dispatch; local role and catalog clocks remain independent.
    pub fn observed_from(&self) -> &str {
        self.local_replica_role.as_ref().map(MssqlDatabaseReplicaRole::observed_at).unwrap_or(&self.observed_at)
    }

    /// Distinguish the documented no-record sentinel from a recorded native time and unavailable metadata.
    /// A recorded success is historical metadata, not a current integrity assessment.
    pub fn has_recorded_checkdb(&self) -> Option<bool> {
        crate::sql_time::catalog_clock_is_checkdb_sentinel(self.last_good_checkdb_without_offset.as_deref()?)
            .map(|is_sentinel| !is_sentinel)
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        serde_json::to_vec(&("mssql-sys-databases", &self.database, &self.native_database_id, &self.observed_at))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(invalid()))
    }

    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && context.is_valid()
            && context
                .target
                .database()
                .is_some_and(|database| database.engine == crate::ID && database.database == self.database)
            && ObservationBounds::new(&context.observed_from, &context.observed_until).is_some_and(|bounds| {
                bounds.contains(&self.observed_at)
                    && self.local_replica_role.as_ref().is_none_or(|role| bounds.contains(role.observed_at()))
            })
            && context.database_writable.zip(self.writable()).is_none_or(|(scope, point)| scope == point)
    }

    /// Native updateability describes this connected database at the point; it is not a general primary-role proof.
    pub fn writable(&self) -> Option<bool> {
        match self.updateability.as_deref() {
            Some("READ_WRITE") => Some(true),
            Some("READ_ONLY") => Some(false),
            _ => None,
        }
    }

    pub fn state(&self, kind: DatabasePropertyCodeKind) -> Option<DatabasePropertyState> {
        use DatabasePropertyCodeKind as K;
        use DatabasePropertyState as S;
        // Documented source-native tinyint codes, never engine names or display descriptions.
        // https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-databases-transact-sql
        match kind {
            K::CatalogState => match self.catalog_state.code? {
                0 => Some(S::Online),
                1 => Some(S::Restoring),
                2 => Some(S::Recovering),
                3 => Some(S::RecoveryPending),
                4 => Some(S::Suspect),
                5 => Some(S::Emergency),
                6 => Some(S::Offline),
                7 => Some(S::Copying),
                10 => Some(S::OfflineSecondary),
                _ => None,
            },
            K::UserAccess => match self.user_access.code? {
                0 => Some(S::MultiUser),
                1 => Some(S::SingleUser),
                2 => Some(S::RestrictedUser),
                _ => None,
            },
            K::SnapshotIsolation => match self.snapshot_isolation.code? {
                0 => Some(S::Off),
                1 => Some(S::On),
                2 => Some(S::TransitionToOff),
                3 => Some(S::TransitionToOn),
                _ => None,
            },
            K::PageVerify => match self.page_verify.code? {
                0 => Some(S::NoVerification),
                1 => Some(S::TornPageDetection),
                2 => Some(S::Checksum),
                _ => None,
            },
            K::DelayedDurability => match self.delayed_durability.code? {
                0 => Some(S::Off),
                1 => Some(S::Allowed),
                2 => Some(S::Forced),
                _ => None,
            },
            K::Containment => match self.containment.code? {
                0 => Some(S::NoContainment),
                1 => Some(S::PartialContainment),
                _ => None,
            },
            K::RecoveryModel => match self.recovery_model.code? {
                1 => Some(S::FullRecovery),
                2 => Some(S::BulkLoggedRecovery),
                3 => Some(S::SimpleRecovery),
                _ => None,
            },
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct DatabasePropertiesRead {
    pub target: CollectionTarget,
    pub context: ObservationReadContext,
    pub source: StateSourceCoverage,
    pub observation: Option<Box<DatabasePropertiesObservation>>,
    pub read_complete: bool,
}
impl DatabasePropertiesRead {
    pub fn is_valid(&self) -> bool {
        let Some(database) = self.target.database() else { return false };
        let count = u32::from(self.observation.is_some());
        self.target.is_valid()
            && self.context.is_valid()
            && self.source.state != culprit_model::SourceState::Empty
            && self.context.native().is_none_or(|context| context.target == self.target)
            && self.source.source == DATABASE_PROPERTIES_SOURCE
            && self.source.is_valid()
            && self.source.records <= 1
            && count <= self.source.records
            && (!self.read_complete || count == self.source.records)
            && self.observation.as_ref().is_none_or(|point| {
                point.is_valid()
                    && point.database == database.database
                    && database.engine == crate::ID
                    && matches!(
                        self.source.state,
                        culprit_model::SourceState::Collected | culprit_model::SourceState::Partial
                    )
                    && self.context.native().is_none_or(|context| point.matches_context(context))
            })
    }
}

fn valid_native_text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_NATIVE_TEXT_BYTES
}
fn canonical_positive(value: &str) -> bool {
    value.parse::<u32>().is_ok_and(|parsed| parsed > 0 && parsed.to_string() == value)
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

const MIN_NEVER_CHECKED_DB_AGE_DAYS: f64 = 14.0;

/// Derive conservative `DBCC CHECKDB` age in days for SQL Server / Azure SQL Managed Instance writable primaries.
/// Azure SQL Database manages physical page verification in cloud storage and reports `1900-01-01`, so it stays `None`.
pub fn integrity_check_age_days(
    properties: &DatabasePropertiesObservation,
    is_azure_sql_database: bool,
) -> Option<f64> {
    if is_azure_sql_database
        || properties.in_standby == Some(true)
        || properties.catalog_read_only == Some(true)
        || properties.updateability.as_deref().is_some_and(|u| u.eq_ignore_ascii_case("READ_ONLY"))
        || matches!(
            &properties.local_replica_role,
            Some(MssqlDatabaseReplicaRole::LocalAvailabilityGroup { is_primary: Some(false), .. })
        )
    {
        return None;
    }
    let raw = properties.last_good_checkdb_without_offset.as_deref()?.trim();
    if raw.starts_with("1900-01-01") {
        let created = properties.catalog_created_without_offset.as_deref()?;
        let created_age = crate::native_time::conservative_offset_free_age_days(created, &properties.observed_at)?;
        return (created_age > MIN_NEVER_CHECKED_DB_AGE_DAYS).then_some(created_age);
    }
    crate::native_time::conservative_offset_free_age_days(raw, &properties.observed_at)
}

pub const UNENCRYPTED_SESSION_COUNT_SQL: &str = "SELECT /* culprit */ COUNT_BIG(*) AS unencrypted_sessions \
                   FROM sys.dm_exec_connections AS c \
                   JOIN sys.dm_exec_sessions AS s ON s.session_id = c.session_id \
                  WHERE s.is_user_process = 1 \
                    AND s.database_id = DB_ID() \
                    AND c.session_id <> @@SPID \
                    AND c.encrypt_option = N'FALSE' \
                 OPTION (MAXDOP 1)";
