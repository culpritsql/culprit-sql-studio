//! The failures of PostgreSQL's server log. The family reads them, and PostgreSQL adds what it says of a deadlock.

pub mod deadlock;

use deadlock::PostgresLogDeadlock;

pub type PostgresLogFailureObservation = family_knowledge::server_log::LogFailure<PostgresLogDeadlock>;
pub type PostgresLogFailuresSnapshot =
    culprit_model::native_failures::NativeFailureBatch<PostgresLogFailureObservation>;
