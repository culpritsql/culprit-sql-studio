//! Only an admitted native vocabulary can make a status word or explanation public.
use culprit_model::redact::{PressureLabels, keep_declared};
use culprit_model::resources::{Pressure, Replica, Signal};
use culprit_model::{Profile, StampLookup};

/// Apply the same label and explanation rules to live samples as to saved signals.
pub fn redact_pressure_signal(signal: &mut Signal, profile: &Profile, lookup: &StampLookup<'_>) {
    signal.redact_label(lookup, |key, scope| profile.scoped_signal_label(key, scope));
    redact_health(signal, profile);
}

fn redact_health(signal: &mut Signal, profile: &Profile) {
    // Source arguments may contain arbitrary text. Only a declared engine explanation is
    // suitable for publication, even when acquisition has not rendered a display string yet.
    if signal.healthy_message.take().is_some() || signal.healthy.as_ref().is_some_and(|text| !text.is_empty()) {
        let explanation = profile.signal_rule(&signal.key).and_then(|rule| rule.explain);
        signal.healthy = Some(explanation.map_or_else(|| "…".into(), |key| culprit_model::i18n::t(key, &[])));
    }
}

fn replica_status(replica: &mut Replica, profile: &Profile) {
    let names = crate::engines::native_spec_for_id(profile.id).replica_statuses(replica.role);
    keep_declared(&mut replica.state, names.states);
    keep_declared(&mut replica.sync, names.sync_modes);
    keep_declared(&mut replica.wal_status, names.wal_states);
    if let Some(error) = &mut replica.error
        && !error.is_empty()
    {
        *error = culprit_model::t!("core.redact.replication_omitted");
    }
}

pub(super) fn redact<'a, 's>(
    p: &mut Pressure,
    selected: &'a str,
    profile: &Profile,
    lookup: &'a StampLookup<'s>,
) -> PressureLabels<'a, 's> {
    let labels = p.redact_labels(selected, lookup, |key, scope| profile.scoped_signal_label(key, scope));
    if let Some(transaction) = &mut p.oldest_transaction {
        let states = crate::engines::native_spec_for_id(profile.id).transaction_states();
        keep_declared(&mut transaction.state, states);
    }
    for signal in &mut p.signals {
        redact_health(signal, profile);
    }
    for replica in &mut p.replicas {
        replica_status(replica, profile);
    }
    labels
}

#[cfg(test)]
mod tests {
    use super::redact;
    use culprit_model::resources::{Pressure, Replica, ReplicaRole, Signal, signal_id};
    use culprit_model::{
        FileKind,
        resources::{FileIo, FileIoContext, FileScope, OpenTransaction, SignalUnit},
        waits::SignalScope,
    };
    use culprit_model::{REDACTED_PLACEHOLDER, SensitiveKind, StampLookup};

    #[test]
    fn restored_connection_context_uses_only_the_recorded_engines_declared_meaning() {
        use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES, YUGABYTE};
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let supports_connections = [MSSQL, POSTGRES, MYSQL, YUGABYTE].contains(&owner.id());
            for (key, explanation) in [
                (signal_id::NEW_CONNECTIONS, culprit_model::t!("health.explain.new_connections")),
                (signal_id::SESSION_LENGTH, culprit_model::t!("health.explain.session_length")),
                (signal_id::SESSIONS_ABANDONED, culprit_model::t!("health.explain.sessions_abandoned")),
            ] {
                let mut signal = Signal::new(key, "Count", 4.0, SignalUnit::Count, SignalScope::Sampled)
                    .with_context("Private reading".into());
                super::redact_pressure_signal(&mut signal, owner.spec(), &StampLookup::unstamped());
                assert!(signal.healthy_message.is_none());
                let expected = if supports_connections { explanation.as_str() } else { "…" };
                assert_eq!(signal.healthy.as_deref(), Some(expected), "{} {key}", owner.id());
            }
        }
    }

    #[test]
    fn published_signal_scope_and_explanation_are_derived_from_the_owner() {
        let marker = "private-scope-argument";
        let profile = &culprit_mssql_portable::PROFILE;
        for (scope, whole) in [(SignalScope::Sampled, "instance"), (SignalScope::SinceStartup, "server")] {
            let mut signal = Signal::new(
                signal_id::COMPILES_PER_BATCH,
                culprit_model::message!("provider.mssql.signal.plans_compiled", whole = marker),
                4.0,
                SignalUnit::Percent,
                scope,
            );
            signal.measurement_scope = Some(culprit_model::MeasurementScope::Server);
            signal.healthy_message =
                Some(culprit_model::message!("provider.mssql.signal.compiles.context", first = marker, last = marker));
            signal.healthy = (scope == SignalScope::Sampled).then(|| marker.into());
            super::redact_pressure_signal(&mut signal, profile, &StampLookup::unstamped());
            assert_eq!(signal.label, culprit_model::t!("provider.mssql.signal.plans_compiled", whole = whole));
            assert_eq!(signal.healthy, Some(culprit_model::t!("health.explain.compiles_per_batch")));
            assert!(!serde_json::to_string(&signal).unwrap().contains(marker));
            let once = signal.clone();
            super::redact_pressure_signal(&mut signal, profile, &StampLookup::shared());
            assert_eq!(signal, once);
        }
    }

    #[test]
    fn published_replica_states_require_the_native_owner_and_role() {
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            for role in [ReplicaRole::Replica, ReplicaRole::ThisServer, ReplicaRole::Slot] {
                let mut replica = Replica::new("secondary", role);
                replica.state = Some("SYNCHRONIZED".into());
                replica.sync = Some("SYNCHRONOUS_COMMIT".into());
                replica.wal_status = Some("reserved".into());
                super::replica_status(&mut replica, owner.spec());
                let expected = owner.id() == culprit_portable_roster::engine_ids::MSSQL && role == ReplicaRole::Replica;
                assert_eq!(replica.state.is_some(), expected);
                assert_eq!(replica.sync.is_some(), expected);
                assert_eq!(
                    replica.wal_status.is_some(),
                    owner.id() == culprit_portable_roster::engine_ids::POSTGRES && role == ReplicaRole::Slot
                );
            }
        }
    }

    #[test]
    fn published_replica_states_do_not_cross_engines_or_native_roles() {
        use culprit_portable_roster::engine_ids::{MYSQL, POSTGRES};

        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            for role in [ReplicaRole::Replica, ReplicaRole::ThisServer, ReplicaRole::Slot] {
                let mut replica = Replica::new("secondary", role);
                replica.state = Some("Connecting".into());
                replica.sync = Some("physical".into());
                replica.wal_status = Some("private-status".into());
                super::replica_status(&mut replica, owner.spec());
                let mysql_receiver = owner.id() == MYSQL && role == ReplicaRole::ThisServer;
                let postgres_slot = owner.id() == POSTGRES && role == ReplicaRole::Slot;
                assert_eq!(replica.state.as_deref(), mysql_receiver.then_some("Connecting"));
                assert_eq!(replica.sync.as_deref(), postgres_slot.then_some("physical"));
                assert_eq!(replica.wal_status, None);

                replica.state = Some("streaming".into());
                replica.sync = Some("sync".into());
                super::replica_status(&mut replica, owner.spec());
                let streaming = owner.id() == POSTGRES && role != ReplicaRole::Slot;
                assert_eq!(replica.state.as_deref(), streaming.then_some("streaming"));
                assert_eq!(replica.sync.as_deref(), streaming.then_some("sync"));
            }
        }
    }

    #[test]
    fn pressure_masks_context_without_merging_log_sources_or_changing_known_categories() {
        let marker = "private-pressure-marker";
        let file = FileIo {
            name: marker.into(),
            name_token: None,
            kind: FileKind::Log,
            context: FileIoContext { replica_id: Some(marker.into()), ..FileIoContext::STORAGE },
            database: Some(marker.into()),
            reads: 0.0,
            read_ms: None,
            queued_read_ms: None,
            read_bytes: None,
            writes: 4_000.0,
            write_ms: Some(120_000.0),
            queued_write_ms: None,
            write_bytes: None,
            logical_size: None,
            maximum_size: None,
            scope: Some(FileScope::Database),
            stats_reset: Some("2026-03-01T10:00:00Z".into()),
            write_operation: Some(culprit_model::resources::FileWriteOperation::Write),
        };
        let mut other = file.clone();
        other.database = Some(format!("{marker}-other"));
        let mut invalid = file.clone();
        invalid.context.replica_id = Some(format!("{marker}\n"));
        invalid.stats_reset = Some(marker.into());
        let mut signal = Signal::new(
            signal_id::CONNECTIONS,
            culprit_model::message!("provider.postgres.signal.connections"),
            79.0,
            SignalUnit::Count,
            SignalScope::Now,
        );
        signal.label = marker.into();
        signal.healthy = Some(marker.into());
        let mut p = Pressure {
            oldest_transaction: Some(OpenTransaction {
                session: marker.into(),
                state: Some("idle in transaction".into()),
                database: Some(marker.into()),
                program: Some(marker.into()),
                ..Default::default()
            }),
            files: vec![file, other, invalid],
            replicas: vec![
                Replica {
                    database: Some("selected".into()),
                    sync: Some("logical".into()),
                    wal_status: Some("lost".into()),
                    ..Replica::new(marker, ReplicaRole::Slot)
                },
                Replica {
                    database: Some(marker.into()),
                    state: Some("streaming".into()),
                    sync: Some("async".into()),
                    lag_seconds: Some(19.0),
                    ..Replica::new(marker, ReplicaRole::Replica)
                },
            ],
            signals: vec![signal, Signal::new(marker, marker, 23.0, SignalUnit::Count, SignalScope::Now)],
            ..Default::default()
        };
        let mut visited = Vec::new();
        p.visit_sensitive(&mut |kind, value| {
            if value == marker {
                visited.push(kind)
            }
        });
        for kind in [
            SensitiveKind::Replica,
            SensitiveKind::DatabaseName,
            SensitiveKind::FilePath,
            SensitiveKind::MetricName,
            SensitiveKind::SessionId,
            SensitiveKind::Epoch,
        ] {
            assert!(visited.contains(&kind), "{kind:?}");
        }
        let profile = &culprit_postgres_portable::PROFILE;
        redact(&mut p, "selected", profile, &StampLookup::unstamped());
        assert!(!serde_json::to_string(&p).unwrap().contains(marker));
        assert_eq!(p.oldest_transaction.as_ref().unwrap().state.as_deref(), Some("idle in transaction"));
        assert!(p.replicas[0].is_logical());
        assert_eq!(p.replicas[0].wal_status.as_deref(), Some("lost"));
        assert_eq!(p.replicas[0].database.as_deref(), Some(REDACTED_PLACEHOLDER));
        assert_ne!(p.replicas[0].database, p.replicas[1].database);
        assert_eq!(p.replicas[1].database, p.files[0].database);
        assert_eq!(p.replicas[1].state.as_deref(), Some("streaming"));
        assert_eq!(p.replicas[1].sync.as_deref(), Some("async"));
        assert_eq!(p.replicas[1].lag_seconds, Some(19.0));
        assert_eq!(p.files[0].stats_reset.as_deref(), Some("2026-03-01T10:00:00Z"));
        assert!(p.files[0].context.is_valid());
        assert!(!p.files[2].context.is_valid());
        assert!(!p.files[0].same_log(&p.files[1]));
        assert_eq!(p.signals[0].key, signal_id::CONNECTIONS);
        assert_eq!(p.signals[0].label, culprit_model::t!("provider.postgres.signal.connections"));
        assert_eq!(p.signals[1].value, 23.0);
        let once = p.clone();
        redact(&mut p, REDACTED_PLACEHOLDER, profile, &StampLookup::shared());
        assert_eq!(once, p);
    }
}
