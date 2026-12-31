//! A PostgreSQL error reading and pure interval calculations over two source reads.
use crate::{diagnostic_incident::PostgresDiagnosticIncident, incident_history::PostgresIncidentFamily};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use std::collections::BTreeMap;

use culprit_model::{Counter, ObservationBounds, ids::valid_evidence_key, valid_digest};
use culprit_protocol::{
    CounterEndpoint, DiagnosticEvidenceRef, NativeRecordIdentity,
    diagnostic_revision::{IncidentRecovery, OldMoment, TroubleOf},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{PostgresReplicationError, PostgresSubscriptionConflict};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresErrorReading {
    pub reference: DiagnosticEvidenceRef,
    pub observed_at: String,
    pub value: Counter,
    pub subscription_conflicts: BTreeMap<PostgresSubscriptionConflict, Counter>,
}

impl PostgresErrorReading {
    fn endpoint(&self) -> CounterEndpoint<'_> {
        CounterEndpoint { reference: &self.reference, at: &self.observed_at, value: self.value }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresErrorInterval {
    pub error: PostgresReplicationError,
    pub member: String,
    pub subject: String,
    /// `None` if nobody had reset the counter at either reading.
    pub reset_at: Option<String>,
    pub before: PostgresErrorReading,
    pub after: PostgresErrorReading,
}

impl DeclaredCase for PostgresErrorInterval {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Database,
        opened_by: crate::questions::OPERATIONAL,
        asks: Asks::Reads(&["postgres.subscription-writers"]),
        limit: IncidentLimit::COUNTER,
        responsible: crate::who::REPLICATION_ERRORS,
        names: &[],
        // The server only counts the errors, so they happened between two reads. Nothing else tells of them.
        over: IncidentRecovery::Moment(OldMoment::OnlyInAnIncident),
        shown_by: |interval| interval.increase().map(Extent::times),
        words: CaseWords { title: Self::title, next_step: Self::guidance, verify: Self::guidance },
    };
}

impl IncidentCase for PostgresErrorInterval {
    type Incident = PostgresDiagnosticIncident;

    fn family(&self) -> PostgresIncidentFamily {
        PostgresIncidentFamily::Database
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        self.after.reference.is_of(identity)
    }

    /// It names its row, and no other shows it.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![self.error.native_source(), self.error.native_counter(), &self.member, &self.subject])
    }

    fn recorded_details(&self) -> Vec<Message> {
        self.conflict_details()
    }
}

impl PostgresErrorInterval {
    pub fn increase(&self) -> Option<u64> {
        increase(self.error, &self.member, &self.subject, self.reset_at.as_deref(), &self.before, &self.after)
    }

    fn title(&self) -> Message {
        title(self.error, &self.subject, self.increase())
    }

    fn guidance(&self) -> Message {
        guidance(self.error, &self.before.observed_at, &self.after.observed_at)
    }

    pub fn subscription_conflict_changes(&self) -> impl Iterator<Item = (PostgresSubscriptionConflict, u64)> + '_ {
        subscription_conflict_changes(&self.before, &self.after)
    }

    pub fn conflict_details(&self) -> Vec<Message> {
        conflict_details(&self.before, &self.after)
    }
}

pub fn increase(
    error: PostgresReplicationError,
    member: &str,
    subject: &str,
    reset_at: Option<&str>,
    before: &PostgresErrorReading,
    after: &PostgresErrorReading,
) -> Option<u64> {
    if !valid_digest(member)
        || !valid_evidence_key(subject)
        || reset_at.is_some_and(|at| ObservationBounds::new(at, &before.observed_at).is_none())
        || [before, after]
            .iter()
            .any(|p| error != PostgresReplicationError::Apply && !p.subscription_conflicts.is_empty())
    {
        return None;
    }
    after.endpoint().increase_from(&before.endpoint(), error.native_source())
}

pub fn title(error: PostgresReplicationError, subject: &str, count: Option<u64>) -> Message {
    let Some(count) = count else { return Message::paragraph(Vec::new()) };
    let formatted = MessageValue::Digits(count.to_string());
    match error {
        PostgresReplicationError::Apply => {
            message!("incident.pg_subscription.apply", n = count, count = formatted, name = subject)
        }
        PostgresReplicationError::InitialSync => {
            message!("incident.pg_subscription.sync", n = count, count = formatted, name = subject)
        }
        PostgresReplicationError::Recovery { conflict } => message!(
            "incident.pg_recovery.cancellations",
            n = count,
            count = formatted,
            name = subject,
            kind = conflict.description()
        ),
    }
}

pub fn guidance(error: PostgresReplicationError, before_at: &str, after_at: &str) -> Message {
    match error {
        PostgresReplicationError::Apply | PostgresReplicationError::InitialSync => {
            message!(
                "incident.pg_subscription.verify",
                from = MessageValue::Timestamp(before_at.to_owned()),
                until = MessageValue::Timestamp(after_at.to_owned())
            )
        }
        PostgresReplicationError::Recovery { .. } => {
            message!(
                "incident.pg_recovery.verify",
                from = MessageValue::Timestamp(before_at.to_owned()),
                until = MessageValue::Timestamp(after_at.to_owned())
            )
        }
    }
}

pub fn subscription_conflict_changes<'a>(
    before: &'a PostgresErrorReading,
    after: &'a PostgresErrorReading,
) -> impl Iterator<Item = (PostgresSubscriptionConflict, u64)> + 'a {
    after.subscription_conflicts.iter().filter_map(|(&kind, after)| {
        let before = before.subscription_conflicts.get(&kind)?.get();
        let change = after.get().checked_sub(before)?;
        (change > 0).then_some((kind, change))
    })
}

pub fn conflict_details(before: &PostgresErrorReading, after: &PostgresErrorReading) -> Vec<Message> {
    subscription_conflict_changes(before, after)
        .map(|(kind, delta)| {
            message!(
                "incident.pg_subscription.concurrent_conflicts",
                count = MessageValue::Digits(delta.to_string()),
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
                origin: Default::default(),
                capture,
                manifest_sha256: digest(observation_id.as_bytes()).into(),
                source_scope_id: digest(b"scope"),
                stream: TelemetryStream::OperationalSamples,
                native_key: NativeRecordIdentity::Operational {
                    source: "pg_stat_subscription_stats".into(),
                    key: digest(b"sub-row"),
                },
                batch_id: batch_id(observation_id, TelemetryStream::OperationalSamples).unwrap(),
                record_id: digest(at.as_bytes()).into(),
                payload_sha256: digest(value.as_bytes()).into(),
                representation_version: REPRESENTATION_VERSION,
                row_ordinal: 0,
            },
            observed_at: at.into(),
            value: Counter::parse(value).unwrap(),
            subscription_conflicts: conflicts.iter().map(|&(k, v)| (k, Counter::parse(v).unwrap())).collect(),
        }
    }

    #[test]
    fn replay_binds_the_original_subscription_key_even_when_the_name_and_counts_match() {
        use crate::replication_errors::{PostgresErrorReadings, PostgresErrorRow};
        use culprit_model::{
            DatabaseIdentity, MeasurementScope, NativeIdentity, ResetMarker, StateSourceCoverage,
            native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
        };
        use culprit_protocol::{ObservedSample, ObservedSourceId, StateSnapshotDescription};

        let error = PostgresReplicationError::Apply;
        let native = error.native_source();
        let name = error.native_counter();
        let observed_at = "2026-01-01T02:00:00Z";
        let reset_at = "2026-01-01T00:00:00Z";
        let member = digest(b"member");
        let database = DatabaseIdentity::server(crate::ID, "shop", "route.invalid", 5432, None);
        let header = StateSnapshotDescription {
            dataset: (),
            observed_from: observed_at.into(),
            observed_until: observed_at.into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(native.into(), 1)],
        };
        let scope = MeasurementScope::Database;
        let mut sample = NativeCounterSample::gauge(name, 7, CounterUnit::Count, scope, native, name);
        sample.nature = CounterNature::Cumulative;
        sample.reset = ResetMarker::At(reset_at.into());
        let counters = NativeCounterSet {
            identity: NativeIdentity::new(native)
                .qualified("dbid", "16384")
                .qualified("postmaster_started_at", reset_at)
                .qualified("subid", "42"),
            scope,
            counters: vec![sample],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: BTreeMap::from([
                ("counter_member".into(), member.clone()),
                ("counter_observed_at".into(), observed_at.into()),
                ("in_recovery".into(), "false".into()),
                ("subname".into(), "orders_sub".into()),
            ]),
        };
        let native_key = NativeRecordIdentity::Operational { source: native.into(), key: counters.key().unwrap() };
        let mut before = reading("obs-1", "2026-01-01T01:00:00Z", "4", &[]);
        let mut after = reading("obs-2", observed_at, "7", &[]);
        before.reference.native_key = native_key.clone();
        after.reference.native_key = native_key;
        let interval = PostgresErrorInterval {
            error,
            member,
            subject: "orders_sub".into(),
            reset_at: Some(reset_at.into()),
            before,
            after,
        };
        let source = ObservedSourceId::new(native);
        let key = counters.key().unwrap();
        let row = || PostgresErrorRow {
            sample: ObservedSample::plain(&source, &key, counters.scope),
            counters: &counters,
            reference: &interval.after.reference,
        };
        assert_eq!(interval.increase(), Some(3));
        assert!(interval.matches_sample(&database, &header, &row()));
        assert!(interval.accepts_identity(&interval.after.reference.native_key));
        let another = NativeRecordIdentity::Operational { source: native.into(), key: digest(b"another row") };
        assert!(!interval.accepts_identity(&another));
        assert!(PostgresErrorReadings::from_samples(&database, &header, [row(), row()]).is_err());
        let mut replaced = counters.clone();
        replaced.identity = replaced.identity.qualified("subid", "43");
        let replacement_key = replaced.key().unwrap();
        let mut different = row();
        different.counters = &replaced;
        different.sample.key = &replacement_key;
        assert!(!interval.matches_sample(&database, &header, &different));
    }

    /// PostgreSQL has no time of a reset until somebody resets the statistics, and hardly anybody ever does that. A restart
    /// gives the server another start time. After the crash of one process it keeps that time, but counts from zero again.
    #[test]
    fn a_counter_that_nobody_ever_reset_is_compared_until_a_reset_a_crash_or_a_restart() {
        use crate::{
            replication_errors::{PostgresErrorReadings, PostgresErrorRow},
            secondary_recovery::PostgresRecoveryConflictKind,
        };
        use culprit_model::{
            DatabaseIdentity, MeasurementScope, NativeIdentity, ResetMarker, StateSourceCoverage,
            native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
        };
        use culprit_protocol::{ObservedSample, ObservedSourceId, StateSnapshotDescription};

        let scope = MeasurementScope::Database;
        let database = DatabaseIdentity::server(crate::ID, "shop", "route.invalid", 5432, None);
        let cancelled = PostgresReplicationError::Recovery { conflict: PostgresRecoveryConflictKind::Snapshot };
        for error in [PostgresReplicationError::Apply, cancelled] {
            let (native, name) = (error.native_source(), error.native_counter());
            let read = |minute: u32, started: &str, errors: u64, reset: ResetMarker| {
                let at = format!("2026-01-01T01:{minute:02}:00Z");
                let mut sample = NativeCounterSample::gauge(name, errors, CounterUnit::Count, scope, native, name);
                (sample.nature, sample.reset) = (CounterNature::Cumulative, reset);
                let mut identity =
                    NativeIdentity::new(native).qualified("dbid", "16384").qualified("postmaster_started_at", started);
                let mut properties = BTreeMap::from([
                    ("counter_member".into(), digest(b"member")),
                    ("counter_observed_at".into(), at.clone()),
                    ("in_recovery".into(), (error == cancelled).to_string()),
                ]);
                if error == cancelled {
                    properties.insert("datname".into(), "shop".into());
                } else {
                    identity = identity.qualified("subid", "42");
                    properties.insert("subname".into(), "orders_sub".into());
                }
                let counters = NativeCounterSet {
                    identity,
                    scope,
                    counters: vec![sample],
                    ratios: vec![],
                    ratio_gaps: vec![],
                    properties,
                };
                let header = StateSnapshotDescription {
                    dataset: (),
                    observed_from: at.clone(),
                    observed_until: at.clone(),
                    records: 1,
                    sources: vec![StateSourceCoverage::collected(native.into(), 1)],
                };
                let key = counters.key().unwrap();
                let mut read = reading(&at, &at, "0", &[]);
                read.reference.native_key =
                    NativeRecordIdentity::Operational { source: native.into(), key: key.clone() };
                let source = ObservedSourceId::new(native);
                let sample = ObservedSample::plain(&source, &key, scope);
                let row = PostgresErrorRow { sample, counters: &counters, reference: &read.reference };
                PostgresErrorReadings::from_samples(&database, &header, [row]).unwrap()
            };
            let started = "2026-01-01T00:00:00Z";
            let first = read(0, started, 4, ResetMarker::Unknown);
            let second = read(5, started, 14, ResetMarker::Unknown);
            let [opened] = &second.changes_since(&first)[..] else { panic!("ten more of {name}") };
            assert_eq!((opened.increase(), opened.reset_at.as_deref()), (Some(10), None), "{name}");
            assert!(second.matches_endpoints(&first, opened), "{name}");
            for (case, later) in [
                ("a reset", read(10, started, 15, ResetMarker::At("2026-01-01T01:06:00Z".into()))),
                ("a crash", read(10, started, 3, ResetMarker::Unknown)),
                ("a restart", read(10, "2026-01-01T01:06:00Z", 15, ResetMarker::Unknown)),
            ] {
                assert!(later.changes_since(&second).is_empty(), "{name}: nobody knows the number before {case}");
            }
        }
    }

    #[test]
    fn subscription_apply_interval_reports_exact_increase_and_conflict_deltas() {
        let member = digest(b"member");
        let before =
            reading("obs-1", "2026-01-01T01:00:00Z", "4", &[(PostgresSubscriptionConflict::InsertExists, "1")]);
        let after = reading("obs-2", "2026-01-01T02:00:00Z", "7", &[(PostgresSubscriptionConflict::InsertExists, "3")]);
        let count = increase(
            PostgresReplicationError::Apply,
            &member,
            "orders_sub",
            Some("2026-01-01T00:00:00Z"),
            &before,
            &after,
        );
        assert_eq!(count, Some(3));
        assert!(!title(PostgresReplicationError::Apply, "orders_sub", count).render().is_empty());
        assert!(
            guidance(PostgresReplicationError::Apply, &before.observed_at, &after.observed_at)
                .render()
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
                Some("2026-01-01T00:00:00Z"),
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
                Some("2026-01-01T00:00:00Z"),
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
                Some("2026-01-01T01:30:00Z"),
                &before,
                &after
            )
            .is_none()
        );
    }
}
