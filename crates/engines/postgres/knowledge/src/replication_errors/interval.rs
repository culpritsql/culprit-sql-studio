//! A PostgreSQL error reading and pure interval calculations over two source reads.
use std::collections::BTreeMap;

use culprit_model::{Counter, ObservationBounds, format, ids::valid_evidence_key, t, valid_digest};
use culprit_protocol::{CounterEndpoint, DiagnosticEvidenceRef};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{PostgresReplicationError, PostgresSubscriptionConflict};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresErrorReading {
    pub reference: DiagnosticEvidenceRef,
    pub observed_at: String,
    pub value: String,
    pub subscription_conflicts: BTreeMap<PostgresSubscriptionConflict, String>,
}

impl PostgresErrorReading {
    fn endpoint(&self) -> CounterEndpoint<'_> {
        CounterEndpoint { reference: &self.reference, at: &self.observed_at, value: &self.value }
    }
}

pub fn increase(
    error: PostgresReplicationError,
    member: &str,
    subject: &str,
    reset_at: &str,
    before: &PostgresErrorReading,
    after: &PostgresErrorReading,
) -> Option<u64> {
    if !valid_digest(member)
        || !valid_evidence_key(subject)
        || ObservationBounds::new(reset_at, &before.observed_at).is_none()
        || [before, after].iter().any(|p| {
            !p.subscription_conflicts.values().all(|v| Counter::parse(v).is_ok())
                || error != PostgresReplicationError::Apply && !p.subscription_conflicts.is_empty()
        })
    {
        return None;
    }
    after.endpoint().increase_from(&before.endpoint(), error.native_source())
}

pub fn title(error: PostgresReplicationError, subject: &str, count: Option<u64>) -> String {
    let Some(count) = count else { return String::new() };
    let formatted = format::digits(count.to_string());
    match error {
        PostgresReplicationError::Apply => {
            t!("incident.pg_subscription.apply", n = count, count = formatted, name = subject)
        }
        PostgresReplicationError::InitialSync => {
            t!("incident.pg_subscription.sync", n = count, count = formatted, name = subject)
        }
        PostgresReplicationError::Recovery { conflict } => t!(
            "incident.pg_recovery.cancellations",
            n = count,
            count = formatted,
            name = subject,
            kind = conflict.description()
        ),
    }
}

pub fn guidance(error: PostgresReplicationError, before_at: &str, after_at: &str) -> String {
    match error {
        PostgresReplicationError::Apply | PostgresReplicationError::InitialSync => {
            t!("incident.pg_subscription.verify", from = before_at, until = after_at)
        }
        PostgresReplicationError::Recovery { .. } => {
            t!("incident.pg_recovery.verify", from = before_at, until = after_at)
        }
    }
}

pub fn subscription_conflict_changes<'a>(
    before: &'a PostgresErrorReading,
    after: &'a PostgresErrorReading,
) -> impl Iterator<Item = (PostgresSubscriptionConflict, u64)> + 'a {
    after.subscription_conflicts.iter().filter_map(|(&kind, after)| {
        let before = before.subscription_conflicts.get(&kind)?.parse::<u64>().ok()?;
        let change = after.parse::<u64>().ok()?.checked_sub(before)?;
        (change > 0).then_some((kind, change))
    })
}

pub fn conflict_details(before: &PostgresErrorReading, after: &PostgresErrorReading) -> Vec<String> {
    subscription_conflict_changes(before, after)
        .map(|(kind, delta)| {
            t!(
                "incident.pg_subscription.concurrent_conflicts",
                count = format::digits(delta.to_string()),
                n = delta,
                detail = kind.description()
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
    use culprit_protocol::{NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream, batch_id};

    fn reading(
        observation_id: &str,
        at: &str,
        value: &str,
        conflicts: &[(PostgresSubscriptionConflict, &str)],
    ) -> PostgresErrorReading {
        let capture = CaptureIdentity {
            observation_id: observation_id.into(),
            revision: Some(CaptureRevision {
                outbox_id: "outbox-1".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        };
        PostgresErrorReading {
            reference: DiagnosticEvidenceRef {
                capture,
                manifest_sha256: digest(observation_id.as_bytes()),
                source_scope_id: digest(b"scope"),
                stream: TelemetryStream::OperationalSamples,
                native_key: NativeRecordIdentity::Operational {
                    source: "pg_stat_subscription_stats".into(),
                    key: digest(b"sub-row"),
                },
                batch_id: batch_id(observation_id, TelemetryStream::OperationalSamples).unwrap(),
                record_id: digest(at.as_bytes()),
                payload_sha256: digest(value.as_bytes()),
                representation_version: REPRESENTATION_VERSION,
                row_ordinal: 0,
            },
            observed_at: at.into(),
            value: value.into(),
            subscription_conflicts: conflicts.iter().map(|&(k, v)| (k, v.into())).collect(),
        }
    }

    #[test]
    fn subscription_apply_interval_reports_exact_increase_and_conflict_deltas() {
        let member = digest(b"member");
        let before =
            reading("obs-1", "2026-01-01T01:00:00Z", "4", &[(PostgresSubscriptionConflict::InsertExists, "1")]);
        let after = reading("obs-2", "2026-01-01T02:00:00Z", "7", &[(PostgresSubscriptionConflict::InsertExists, "3")]);
        let count =
            increase(PostgresReplicationError::Apply, &member, "orders_sub", "2026-01-01T00:00:00Z", &before, &after);
        assert_eq!(count, Some(3));
        assert!(!title(PostgresReplicationError::Apply, "orders_sub", count).is_empty());
        assert!(
            guidance(PostgresReplicationError::Apply, &before.observed_at, &after.observed_at)
                .contains("2026-01-01T01:00:00Z")
        );
        assert_eq!(
            subscription_conflict_changes(&before, &after).collect::<Vec<_>>(),
            vec![(PostgresSubscriptionConflict::InsertExists, 2)]
        );
        assert_eq!(conflict_details(&before, &after).len(), 1);
    }

    #[test]
    fn non_apply_conflicts_or_reset_after_before_withhold_increase() {
        let member = digest(b"member");
        let mut before =
            reading("obs-1", "2026-01-01T01:00:00Z", "1", &[(PostgresSubscriptionConflict::InsertExists, "1")]);
        let mut after =
            reading("obs-2", "2026-01-01T02:00:00Z", "2", &[(PostgresSubscriptionConflict::InsertExists, "2")]);
        assert!(
            increase(
                PostgresReplicationError::InitialSync,
                &member,
                "orders_sub",
                "2026-01-01T00:00:00Z",
                &before,
                &after
            )
            .is_none()
        );
        before.subscription_conflicts.clear();
        after.subscription_conflicts.clear();
        assert_eq!(
            increase(
                PostgresReplicationError::InitialSync,
                &member,
                "orders_sub",
                "2026-01-01T00:00:00Z",
                &before,
                &after
            ),
            Some(1)
        );
        assert!(
            increase(
                PostgresReplicationError::InitialSync,
                &member,
                "orders_sub",
                "2026-01-01T01:30:00Z",
                &before,
                &after
            )
            .is_none()
        );
    }
}
