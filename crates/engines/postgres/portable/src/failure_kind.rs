//! Stable SQLSTATE condition tags also used by readers built without native telemetry.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The condition reported by SQLSTATE. A native error condition does not identify the memory/resource consumer.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum PostgresFailureKind {
    SequenceLimit,
    SerializationFailure,
    DataCorrupted,
    IndexCorrupted,
    AllocationFailure,
    Deadlock,
    QueryCanceled,
    InsufficientResources,
    DiskFull,
    TooManyConnections,
    ConfigurationLimit,
    ProgramLimit,
    LockNotAvailable,
    AdminShutdown,
    CrashShutdown,
    CannotConnectNow,
    DatabaseDropped,
    IdleSessionTimeout,
    IdleTransactionTimeout,
    TransactionTimeout,
    Unclassified,
}
impl PostgresFailureKind {
    pub fn from_sql_state(code: &str) -> Self {
        match code {
            "2200H" => Self::SequenceLimit,
            "40001" => Self::SerializationFailure,
            "XX001" => Self::DataCorrupted,
            "XX002" => Self::IndexCorrupted,
            "53200" => Self::AllocationFailure,
            "40P01" => Self::Deadlock,
            "57014" => Self::QueryCanceled,
            "53000" => Self::InsufficientResources,
            "53100" => Self::DiskFull,
            "53300" => Self::TooManyConnections,
            "53400" => Self::ConfigurationLimit,
            "54000" | "54001" | "54011" | "54023" => Self::ProgramLimit,
            "55P03" => Self::LockNotAvailable,
            "57P01" => Self::AdminShutdown,
            "57P02" => Self::CrashShutdown,
            "57P03" => Self::CannotConnectNow,
            "57P04" => Self::DatabaseDropped,
            "57P05" => Self::IdleSessionTimeout,
            "25P03" => Self::IdleTransactionTimeout,
            "25P04" => Self::TransactionTimeout,
            _ => Self::Unclassified,
        }
    }
}
