//! A PostgreSQL error interval records how many native events occurred between two source reads.
use super::*;
use std::collections::BTreeMap;
mod conflicts;
pub use conflicts::PostgresSubscriptionConflict;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case", tag = "kind")]
#[ts(export)]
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
pub struct PostgresErrorReading {
    pub reference: DiagnosticEvidenceRef,
    pub observed_at: String,
    pub value: String,
    pub subscription_conflicts: BTreeMap<PostgresSubscriptionConflict, String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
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
        let bounds = ObservationBounds::new(&self.before.observed_at, &self.after.observed_at)?;
        if !bounds.has_positive_duration()
            || !bounds.duration_at_most(std::time::Duration::from_secs(60 * MAX_REPLICATION_COMPARISON_MINUTES as u64))
            || ObservationBounds::new(&self.reset_at, &self.before.observed_at).is_none()
            || !valid_digest(&self.member)
            || !valid_key(&self.subject)
            || self.before.reference.source_scope_id != self.after.reference.source_scope_id
            || self.before.reference.capture == self.after.reference.capture
            || self.before.reference.native_key != self.after.reference.native_key
            || !matches!(&self.after.reference.native_key, NativeRecordIdentity::Operational {source,..} if source == self.error.native_source())
            || ![&self.before, &self.after].iter().all(|p| {
                p.reference.is_valid()
                    && exact_counter(&p.value)
                    && p.subscription_conflicts.values().all(|v| exact_counter(v))
                    && (self.error == PostgresReplicationError::Apply || p.subscription_conflicts.is_empty())
            })
        {
            return None;
        }
        self.after.value.parse::<u64>().ok()?.checked_sub(self.before.value.parse().ok()?).filter(|delta| *delta > 0)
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
