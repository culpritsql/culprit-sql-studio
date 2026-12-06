//! A PostgreSQL error interval records how many native events occurred between two source reads.
use crate::telemetry::{PostgresRecoveryConflictKind, exact_counter, valid_key};
use culprit_model::{ObservationBounds, valid_digest};
use culprit_protocol::DiagnosticEvidenceRef;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;
mod accessors;
mod conflicts;
pub use conflicts::PostgresSubscriptionConflict;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case", tag = "kind")]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

    fn counters() -> impl Iterator<Item = Self> {
        [Self::Apply, Self::InitialSync]
            .into_iter()
            .chain(PostgresRecoveryConflictKind::ALL.iter().map(|&conflict| Self::Recovery { conflict }))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresErrorReading {
    pub reference: DiagnosticEvidenceRef,
    pub observed_at: String,
    pub value: String,
    pub subscription_conflicts: BTreeMap<PostgresSubscriptionConflict, String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresErrorInterval {
    pub error: PostgresReplicationError,
    pub member: String,
    pub subject: String,
    pub reset_at: String,
    pub before: PostgresErrorReading,
    pub after: PostgresErrorReading,
}

impl PostgresErrorInterval {
    pub fn increase(&self) -> Option<u64> {
        if !valid_digest(&self.member)
            || !valid_key(&self.subject)
            || ObservationBounds::new(&self.reset_at, &self.before.observed_at).is_none()
            || [&self.before, &self.after].iter().any(|p| {
                !p.subscription_conflicts.values().all(|v| exact_counter(v))
                    || self.error != PostgresReplicationError::Apply && !p.subscription_conflicts.is_empty()
            })
        {
            return None;
        }
        self.after.endpoint().increase_from(&self.before.endpoint(), self.error.native_source())
    }
}

mod frame;
mod history;
pub use frame::PostgresErrorFrame;
pub use history::{postgres_error_history_source, postgres_error_predecessor};

impl PostgresErrorInterval {
    pub fn title(&self) -> String {
        let Some(count) = self.increase() else { return String::new() };
        let formatted = crate::format::digits(count.to_string());
        match self.error {
            PostgresReplicationError::Apply => {
                crate::t!("incident.pg_subscription.apply", n = count, count = formatted, name = &self.subject)
            }
            PostgresReplicationError::InitialSync => {
                crate::t!("incident.pg_subscription.sync", n = count, count = formatted, name = &self.subject)
            }
            PostgresReplicationError::Recovery { conflict } => crate::t!(
                "incident.pg_recovery.cancellations",
                n = count,
                count = formatted,
                name = &self.subject,
                kind = conflict.description()
            ),
        }
    }

    pub fn guidance(&self) -> String {
        match self.error {
            PostgresReplicationError::Apply | PostgresReplicationError::InitialSync => crate::t!(
                "incident.pg_subscription.verify",
                from = &self.before.observed_at,
                until = &self.after.observed_at
            ),
            PostgresReplicationError::Recovery { .. } => {
                crate::t!(
                    "incident.pg_recovery.verify",
                    from = &self.before.observed_at,
                    until = &self.after.observed_at
                )
            }
        }
    }
}

impl PostgresErrorReading {
    fn endpoint(&self) -> culprit_protocol::CounterEndpoint<'_> {
        culprit_protocol::CounterEndpoint { reference: &self.reference, at: &self.observed_at, value: &self.value }
    }
}
