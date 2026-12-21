//! Only an admitted native vocabulary can make a status word or explanation public.
use culprit_model::redact::PressureLabels;
#[cfg(test)]
use culprit_model::resources::Replica;
use culprit_model::resources::{Pressure, Signal};
use culprit_model::{Profile, StampLookup};

/// Apply the same label and explanation rules to live samples as to saved signals.
pub fn redact_pressure_signal(signal: &mut Signal, profile: &Profile, lookup: &StampLookup<'_>) {
    culprit_model::redact::redact_pressure_signal_with(signal, profile, lookup, |key| culprit_model::i18n::t(key, &[]));
}

#[cfg(test)]
fn replica_status(replica: &mut Replica, profile: &Profile) {
    let names = crate::engines::native_spec_for_id(profile.id).source_vocabulary().replica_statuses(replica.role);
    culprit_model::redact::redact_replica_status(replica, names, || {
        culprit_model::t!("core.redact.replication_omitted")
    });
}

pub(super) fn redact<'a, 's>(
    p: &mut Pressure,
    selected: &'a str,
    profile: &Profile,
    vocabulary: &dyn crate::NativeSourceVocabulary,
    lookup: &'a StampLookup<'s>,
) -> PressureLabels<'a, 's> {
    culprit_model::redact::redact_pressure_base(
        p,
        selected,
        profile,
        lookup,
        profile.session_states(),
        |role| vocabulary.replica_statuses(role),
        |key| culprit_model::i18n::t(key, &[]),
        || culprit_model::t!("core.redact.replication_omitted"),
    )
}

#[cfg(test)]
mod tests {
    use culprit_model::resources::{Pressure, Replica, ReplicaRole, Signal, signal_id};
    use culprit_model::{
        FileKind,
        resources::{FileIo, FileIoContext, FileScope, OpenTransaction, SignalUnit},
        waits::SignalScope,
    };
    use culprit_model::{REDACTED_PLACEHOLDER, SensitiveKind, StampLookup};

    fn redact(pressure: &mut Pressure, selected: &str, profile: &culprit_model::Profile, lookup: &StampLookup<'_>) {
        let vocabulary = crate::engines::native_spec_for_id(profile.id).source_vocabulary();
        super::redact(pressure, selected, profile, vocabulary, lookup);
    }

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

    #[test]
    fn yugabyte_oldest_transaction_state_survives_redaction_and_rejects_foreign_states() {
        let profile = &culprit_yugabyte_portable::PROFILE;
        for state in ["active", "idle", "idle in transaction", "idle in transaction (aborted)"] {
            let mut p = Pressure {
                oldest_transaction: Some(OpenTransaction {
                    session: "42".into(),
                    state: Some(state.into()),
                    database: Some("secret_db".into()),
                    program: Some("secret_app".into()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            redact(&mut p, "selected", profile, &StampLookup::unstamped());
            assert_eq!(p.oldest_transaction.as_ref().unwrap().state.as_deref(), Some(state), "{state}");
        }

        let mut foreign = Pressure {
            oldest_transaction: Some(OpenTransaction {
                session: "42".into(),
                state: Some("running".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        redact(&mut foreign, "selected", profile, &StampLookup::unstamped());
        assert_eq!(foreign.oldest_transaction.as_ref().unwrap().state, None);
    }

    #[test]
    fn query_progress_redaction_enforces_per_engine_vocabularies_and_blocks_identifier_smuggling() {
        use crate::redact::redact_query_progress_fields;

        let pg = &culprit_postgres_portable::PROFILE;
        let mssql = &culprit_mssql_portable::PROFILE;
        let mysql = &culprit_mysql_portable::PROFILE;

        // Valid PostgreSQL fields survive on PostgreSQL.
        let expected_pg_basis = culprit_model::t!("provider.postgres.progress.basis", view = "pg_stat_progress_vacuum");
        let mut pg_state = Some("active".to_owned());
        let mut pg_wait = Some("Client: ClientWrite".to_owned());
        let mut pg_phase = Some("VACUUM: scanning heap".to_owned());
        let mut pg_basis = Some(expected_pg_basis.clone());
        redact_query_progress_fields(pg, &mut pg_state, &mut pg_wait, &mut pg_phase, &mut pg_basis);
        assert_eq!(pg_state.as_deref(), Some("active"));
        assert_eq!(pg_wait.as_deref(), Some("Client: ClientWrite"));
        assert_eq!(pg_phase.as_deref(), Some("VACUUM: scanning heap"));
        assert_eq!(pg_basis.as_deref(), Some(expected_pg_basis.as_str()));

        // MSSQL state, wait, and phase cannot be smuggled through a PostgreSQL QueryProgress.
        let mut smuggled_state = Some("running".to_owned());
        let mut smuggled_wait = Some("PAGEIOLATCH_SH".to_owned());
        let mut smuggled_phase = Some("BACKUP DATABASE".to_owned());
        let mut smuggled_basis = Some("estimated_completion_time".to_owned());
        redact_query_progress_fields(
            pg,
            &mut smuggled_state,
            &mut smuggled_wait,
            &mut smuggled_phase,
            &mut smuggled_basis,
        );
        assert_eq!(smuggled_state.as_deref(), Some(REDACTED_PLACEHOLDER));
        assert_eq!(smuggled_wait.as_deref(), Some(REDACTED_PLACEHOLDER));
        assert_eq!(smuggled_phase.as_deref(), Some(REDACTED_PLACEHOLDER));
        assert_eq!(smuggled_basis.as_deref(), Some(REDACTED_PLACEHOLDER));

        // PostgreSQL state, wait, and phase cannot be smuggled through an MSSQL QueryProgress.
        let mut rev_state = Some("active".to_owned());
        let mut rev_wait = Some("Client: ClientWrite".to_owned());
        let mut rev_phase = Some("VACUUM: scanning heap".to_owned());
        let mut rev_basis = Some("heap blocks".to_owned());
        redact_query_progress_fields(mssql, &mut rev_state, &mut rev_wait, &mut rev_phase, &mut rev_basis);
        assert_eq!(rev_state.as_deref(), Some(REDACTED_PLACEHOLDER));
        assert_eq!(rev_wait.as_deref(), Some(REDACTED_PLACEHOLDER));
        assert_eq!(rev_phase.as_deref(), Some(REDACTED_PLACEHOLDER));
        assert_eq!(rev_basis.as_deref(), Some(REDACTED_PLACEHOLDER));

        // Arbitrary database, table, and file names inside phase/wait are withheld even under wait_rules prefixes.
        for (profile, bad_wait, bad_phase) in [
            (pg, "Lock: secret_db.secret_table", "VACUUM: secret_db.secret_table"),
            (mssql, "LATCH_secret_db_orders", "BACKUP DATABASE secret_db"),
            (mysql, "wait/io/file/secret_db/orders.ibd", "stage/sql/SELECT * FROM secret_db.orders"),
        ] {
            let mut state = None;
            let mut wait = Some(bad_wait.to_owned());
            let mut phase = Some(bad_phase.to_owned());
            let mut basis = Some("secret_db.orders".to_owned());
            redact_query_progress_fields(profile, &mut state, &mut wait, &mut phase, &mut basis);
            assert_eq!(wait.as_deref(), Some(REDACTED_PLACEHOLDER), "{} wait {bad_wait}", profile.id);
            assert_eq!(phase.as_deref(), Some(REDACTED_PLACEHOLDER), "{} phase {bad_phase}", profile.id);
            assert_eq!(basis.as_deref(), Some(REDACTED_PLACEHOLDER), "{} basis", profile.id);
        }
    }
}
