//! PostgreSQL names recovery and subscription conflicts independently of apply and sync totals.
use crate::secondary_recovery::PostgresRecoveryConflictKind;
use culprit_model::{i18n::Message, message};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod frame;
pub mod interval;
mod sample;
pub use frame::{PostgresErrorReadings, PostgresErrorRow};
pub use interval::{PostgresErrorInterval, PostgresErrorReading};
pub use sample::ReplicationErrorSample;

/// This release counts the failed first copies of tables and those of sequences apart. An older one has only the tables.
pub const SYNC_ERRORS_APART: u32 = 190_000;

/// How often a first copy failed, for this row of `pg_stat_subscription_stats`.
pub fn sync_errors_sql(version: u32, row: &str) -> String {
    if version < SYNC_ERRORS_APART {
        return format!("{row}.sync_error_count");
    }
    format!("({row}.sync_table_error_count+{row}.sync_seq_error_count)")
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case", tag = "kind")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PostgresReplicationError {
    Apply,
    InitialSync,
    Recovery { conflict: PostgresRecoveryConflictKind },
}

impl PostgresReplicationError {
    pub fn native_source(self) -> &'static str {
        match self {
            Self::Apply | Self::InitialSync => "pg_stat_subscription_stats",
            Self::Recovery { .. } => "pg_stat_database_conflicts",
        }
    }

    pub fn native_counter(self) -> &'static str {
        match self {
            Self::Apply => "apply_error_count",
            Self::InitialSync => "sync_error_count",
            Self::Recovery { conflict } => conflict.native_name(),
        }
    }

    pub fn accepts_counter(source: &str, name: &str) -> bool {
        Self::counters().any(|error| error.native_source() == source && error.native_counter() == name)
            || source == Self::Apply.native_source() && PostgresSubscriptionConflict::from_native(name).is_some()
    }

    pub fn counters() -> impl Iterator<Item = Self> {
        [Self::Apply, Self::InitialSync]
            .into_iter()
            .chain(PostgresRecoveryConflictKind::ALL.iter().map(|&conflict| Self::Recovery { conflict }))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PostgresSubscriptionConflict {
    InsertExists,
    UpdateOriginDiffers,
    UpdateExists,
    UpdateMissing,
    UpdateDeleted,
    DeleteOriginDiffers,
    DeleteMissing,
    MultipleUnique,
}

impl PostgresSubscriptionConflict {
    pub const ALL: &'static [Self] = &[
        Self::InsertExists,
        Self::UpdateOriginDiffers,
        Self::UpdateExists,
        Self::UpdateMissing,
        Self::UpdateDeleted,
        Self::DeleteOriginDiffers,
        Self::DeleteMissing,
        Self::MultipleUnique,
    ];
    pub fn native_name(self) -> &'static str {
        match self {
            Self::InsertExists => "confl_insert_exists",
            Self::UpdateOriginDiffers => "confl_update_origin_differs",
            Self::UpdateExists => "confl_update_exists",
            Self::UpdateMissing => "confl_update_missing",
            // From PostgreSQL 19 on.
            Self::UpdateDeleted => "confl_update_deleted",
            Self::DeleteOriginDiffers => "confl_delete_origin_differs",
            Self::DeleteMissing => "confl_delete_missing",
            Self::MultipleUnique => "confl_multiple_unique_conflicts",
        }
    }
    pub fn from_native(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.native_name() == name)
    }
    pub fn description(self) -> Message {
        match self {
            Self::InsertExists => message!("incident.pg_subscription.conflict.insert_exists"),
            Self::UpdateOriginDiffers => message!("incident.pg_subscription.conflict.update_origin_differs"),
            Self::UpdateExists => message!("incident.pg_subscription.conflict.update_exists"),
            Self::UpdateMissing => message!("incident.pg_subscription.conflict.update_missing"),
            Self::UpdateDeleted => message!("incident.pg_subscription.conflict.update_deleted"),
            Self::DeleteOriginDiffers => message!("incident.pg_subscription.conflict.delete_origin_differs"),
            Self::DeleteMissing => message!("incident.pg_subscription.conflict.delete_missing"),
            Self::MultipleUnique => message!("incident.pg_subscription.conflict.multiple_unique_conflicts"),
        }
    }
}
