//! Only an admitted native vocabulary can make a status word or explanation public.
use culprit_check_kit::own_policies::OwnPolicies;
use culprit_model::Profile;
/// Live samples follow the same label and explanation rules as saved signals.
pub use culprit_model::redact::redact_pressure_signal;
use culprit_model::resources::Pressure;
#[cfg(test)]
use culprit_model::resources::Replica;

#[cfg(test)]
fn replica_status(replica: &mut Replica, profile: &Profile) {
    let own = crate::own_policies(profile.id).statement_error;
    culprit_model::redact::redact_replica_status(replica, |error| own?(profile, error));
}

pub(super) fn redact(pressure: &mut Pressure, selected: &str, profile: &Profile, own: &OwnPolicies) {
    culprit_model::redact::redact_pressure(pressure, selected, profile, |error| own.statement_error?(profile, error));
}

#[cfg(test)]
mod tests {
    use culprit_model::REDACTED_PLACEHOLDER;
    use culprit_model::resources::{Pressure, Replica, ReplicaRole, Signal, signal_id};
    use culprit_model::{
        FileKind,
        resources::{FileIo, FileIoContext, FileScope, OpenTransaction, SignalUnit},
        waits::SignalScope,
    };

    #[test]
    fn a_shared_signal_keeps_our_explanation_and_hides_an_engines_words() {
        let ours = culprit_model::message!("health.explain.new_connections");
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            for (context, shown) in [(ours.clone(), ours.render()), ("Private reading".into(), "…".to_owned())] {
                let mut signal =
                    Signal::new(signal_id::NEW_CONNECTIONS, "Count", 4.0, SignalUnit::Count, SignalScope::Sampled)
                        .with_context(context);
                super::redact_pressure_signal(&mut signal, owner.spec());
                assert_eq!(signal.healthy.as_deref(), Some(shown.as_str()), "{}", owner.id());
            }
        }
    }

    #[test]
    fn the_scope_of_a_published_signal_is_derived_from_the_owner() {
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
            let explained = culprit_model::message!("health.explain.compiles_per_batch");
            signal.healthy = Some(explained.clone().into());
            super::redact_pressure_signal(&mut signal, profile);
            assert_eq!(signal.label, culprit_model::t!("provider.mssql.signal.plans_compiled", whole = whole));
            assert_eq!(signal.healthy, Some(explained.into()));
            assert!(!serde_json::to_string(&signal).unwrap().contains(marker));
            let once = signal.clone();
            super::redact_pressure_signal(&mut signal, profile);
            assert_eq!(signal, once);
        }
    }

    /// The words of a replica as a shared copy shows them: its state, how it's in step, and what is kept for its slot.
    fn shared_words(profile: &culprit_model::Profile, role: ReplicaRole, words: [&str; 3]) -> [Option<String>; 3] {
        let [state, sync, wal_status] = words.map(|word| (!word.is_empty()).then(|| word.to_owned()));
        let mut replica = Replica { state, sync, wal_status, ..Replica::new("secondary", role) };
        super::replica_status(&mut replica, profile);
        [replica.state, replica.sync, replica.wal_status]
    }

    fn assert_shown(profile: &culprit_model::Profile, role: ReplicaRole, words: [&str; 3]) {
        assert_eq!(shared_words(profile, role, words).map(Option::unwrap_or_default), words, "{role:?}");
    }

    #[test]
    fn a_shared_copy_shows_a_replication_state_of_a_later_postgres() {
        let profile = &culprit_postgres_portable::PROFILE;
        assert_shown(profile, ReplicaRole::Replica, ["streaming", "quorum", ""]);
        assert_shown(profile, ReplicaRole::Replica, ["flushing", "remote_apply", ""]);
        assert_shown(profile, ReplicaRole::Slot, ["", "logical", "lost"]);
        assert_shown(profile, ReplicaRole::Slot, ["", "failover", "archived"]);
    }

    #[test]
    fn a_shared_copy_shows_a_replication_state_of_a_later_mysql() {
        let profile = &culprit_mysql_portable::PROFILE;
        assert_shown(profile, ReplicaRole::ThisServer, ["Connecting", "", ""]);
        assert_shown(profile, ReplicaRole::ThisServer, ["Preparing", "", ""]);
    }

    #[test]
    fn a_shared_copy_shows_a_replication_state_of_a_later_sql_server() {
        let profile = &culprit_mssql_portable::PROFILE;
        assert_shown(profile, ReplicaRole::Replica, ["NOT SYNCHRONIZING", "CONFIGURATION_ONLY", ""]);
        assert_shown(profile, ReplicaRole::Replica, ["RESUMING", "asynchronous commit", ""]);
        // The other side of a geo link.
        assert_shown(profile, ReplicaRole::ThisServer, ["CATCH_UP", "asynchronous", ""]);
    }

    #[test]
    fn a_shared_replica_hides_its_error_and_a_state_that_can_carry_a_value() {
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            for role in [ReplicaRole::Replica, ReplicaRole::ThisServer, ReplicaRole::Slot] {
                let words = ["Duplicate entry 'alice'", "order 4711", "alice@example.com"];
                assert_eq!(shared_words(owner.spec(), role, words), [None, None, None], "{} {role:?}", owner.id());
                // An error stays hidden also when it's written in letters only.
                let mut replica =
                    Replica { error: Some("cannot apply the row of alice".into()), ..Replica::new("secondary", role) };
                super::replica_status(&mut replica, owner.spec());
                assert_eq!(replica.error.as_deref(), Some("…"), "{} {role:?}", owner.id());
            }
        }
    }

    #[test]
    fn shared_pressure_names_its_files_and_replicas_without_merging_log_sources() {
        let marker = "private-pressure-marker";
        let file = FileIo {
            name: marker.into(),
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
        signal.healthy = Some(culprit_model::LocalizedText::engine(marker));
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
        let profile = &culprit_postgres_portable::PROFILE;
        super::redact(&mut p, "selected", profile, crate::own_policies(profile.id));
        assert_eq!(p.oldest_transaction.as_ref().unwrap().state.as_deref(), Some("idle in transaction"));
        assert!(p.replicas[0].is_logical());
        assert_eq!(p.replicas[0].wal_status.as_deref(), Some("lost"));
        assert_eq!([&*p.replicas[0].name, &*p.replicas[1].name], [marker, marker]);
        assert_eq!(p.replicas[0].database.as_deref(), Some("selected"));
        assert_eq!(p.replicas[1].database.as_deref(), Some(marker));
        assert_eq!(p.replicas[1].state.as_deref(), Some("streaming"));
        assert_eq!(p.replicas[1].sync.as_deref(), Some("async"));
        assert_eq!(p.replicas[1].lag_seconds, Some(19.0));
        assert_eq!(p.files[0].stats_reset.as_deref(), Some("2026-03-01T10:00:00Z"));
        assert!(p.files[0].context.is_valid());
        assert!(!p.files[2].context.is_valid());
        assert_ne!(p.files[0].reference(), p.files[1].reference());
        assert_eq!(p.signals[0].key, signal_id::CONNECTIONS);
        assert_eq!(p.signals[0].label, culprit_model::t!("provider.postgres.signal.connections"));
        assert_eq!(p.signals[1].value, 23.0);
        let once = p.clone();
        super::redact(&mut p, "selected", profile, crate::own_policies(profile.id));
        assert_eq!(once, p);
    }

    #[test]
    fn yugabyte_shows_the_state_of_its_oldest_transaction_and_hides_a_value_in_it() {
        let profile = &culprit_yugabyte_portable::PROFILE;
        for state in ["active", "idle", "idle in transaction", "idle in transaction (aborted)", "waiting for a node"] {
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
            super::redact(&mut p, "selected", profile, crate::own_policies(profile.id));
            assert_eq!(p.oldest_transaction.as_ref().unwrap().state.as_deref(), Some(state), "{state}");
        }

        let mut value = Pressure {
            oldest_transaction: Some(OpenTransaction {
                session: "42".into(),
                state: Some("name = 'alice'".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        super::redact(&mut value, "selected", profile, crate::own_policies(profile.id));
        assert_eq!(value.oldest_transaction.as_ref().unwrap().state, None);
    }

    #[test]
    fn query_progress_shows_the_servers_state_and_only_the_waits_and_phases_its_engine_knows() {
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

        // A state is shown without a list. MSSQL wait and phase cannot be smuggled through a PostgreSQL QueryProgress.
        let mut later_state = Some("waiting for replay".to_owned());
        let mut smuggled_wait = Some("PAGEIOLATCH_SH".to_owned());
        let mut smuggled_phase = Some("BACKUP DATABASE".to_owned());
        let mut smuggled_basis = Some("estimated_completion_time".to_owned());
        redact_query_progress_fields(
            pg,
            &mut later_state,
            &mut smuggled_wait,
            &mut smuggled_phase,
            &mut smuggled_basis,
        );
        assert_eq!(later_state.as_deref(), Some("waiting for replay"));
        assert_eq!(smuggled_wait.as_deref(), Some(REDACTED_PLACEHOLDER));
        assert_eq!(smuggled_phase.as_deref(), Some(REDACTED_PLACEHOLDER));
        assert_eq!(smuggled_basis.as_deref(), Some(REDACTED_PLACEHOLDER));

        // PostgreSQL wait and phase cannot be smuggled through an MSSQL QueryProgress.
        let mut rev_wait = Some("Client: ClientWrite".to_owned());
        let mut rev_phase = Some("VACUUM: scanning heap".to_owned());
        let mut rev_basis = Some("heap blocks".to_owned());
        redact_query_progress_fields(mssql, &mut None, &mut rev_wait, &mut rev_phase, &mut rev_basis);
        assert_eq!(rev_wait.as_deref(), Some(REDACTED_PLACEHOLDER));
        assert_eq!(rev_phase.as_deref(), Some(REDACTED_PLACEHOLDER));
        assert_eq!(rev_basis.as_deref(), Some(REDACTED_PLACEHOLDER));

        // Arbitrary database, table, and file names inside phase/wait are withheld even under wait_rules prefixes.
        for (profile, bad_wait, bad_phase) in [
            (pg, "Lock: secret_db.secret_table", "VACUUM: secret_db.secret_table"),
            (mssql, "LATCH_secret_db_orders", "BACKUP DATABASE secret_db"),
            (mysql, "wait/io/file/secret_db/orders.ibd", "stage/sql/SELECT * FROM secret_db.orders"),
        ] {
            let mut state = Some(format!("{bad_phase}: 7"));
            let mut wait = Some(bad_wait.to_owned());
            let mut phase = Some(bad_phase.to_owned());
            let mut basis = Some("secret_db.orders".to_owned());
            redact_query_progress_fields(profile, &mut state, &mut wait, &mut phase, &mut basis);
            assert_eq!(state.as_deref(), Some(REDACTED_PLACEHOLDER), "{} state", profile.id);
            assert_eq!(wait.as_deref(), Some(REDACTED_PLACEHOLDER), "{} wait {bad_wait}", profile.id);
            assert_eq!(phase.as_deref(), Some(REDACTED_PLACEHOLDER), "{} phase {bad_phase}", profile.id);
            assert_eq!(basis.as_deref(), Some(REDACTED_PLACEHOLDER), "{} basis", profile.id);
        }
    }
}
