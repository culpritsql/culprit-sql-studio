//! A portable pressure reading may mix measurements, native status words and arbitrary
//! labels. Only the admitted source's vocabulary can make a status word public.
use super::labels::DetachedLabels;
use culprit_model::redact::keep_declared;
use culprit_model::resources::{FileIo, Pressure, Replica, Signal, signal_id};
use culprit_model::{Profile, REDACTED_PLACEHOLDER, SensitiveKind, StampLookup};

pub(super) fn visit(p: &Pressure, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(transaction) = &p.oldest_transaction {
        visit(transaction.holder.sensitive_kind(), &transaction.session);
        if let Some(database) = &transaction.database {
            visit(SensitiveKind::DatabaseName, database);
        }
    }
    for signal in &p.signals {
        if !signal_id::is_declared(&signal.key) {
            visit(SensitiveKind::MetricName, &signal.key);
        }
    }
    for file in &p.files {
        visit(SensitiveKind::FilePath, &file.name);
        if let Some(database) = &file.database {
            visit(SensitiveKind::DatabaseName, database);
        }
        if let Some(replica) = &file.context.replica_id {
            visit(SensitiveKind::Replica, replica);
        }
        if let Some(at) = &file.stats_reset
            && !culprit_model::redact::is_valid_timestamp(at)
        {
            visit(SensitiveKind::Epoch, at);
        }
    }
    for replica in &p.replicas {
        visit(SensitiveKind::Replica, &replica.name);
        if let Some(database) = &replica.database {
            visit(SensitiveKind::DatabaseName, database);
        }
    }
}

/// Apply the same projection to live samples and saved pressure signals. A translated
/// label is rendered from the sanitized message, never from its cached display string.
pub fn redact_pressure_signal(signal: &mut Signal, profile: &Profile, lookup: &StampLookup<'_>) {
    if !signal_id::is_declared(&signal.key) {
        signal.key = lookup.mask(SensitiveKind::MetricName, &signal.key);
    }
    // Older reports stored the scope selector as free text. Only the admitted
    // profile may rebuild it from the measurement, including server vs instance.
    if signal.measurement_scope == Some(culprit_model::MeasurementScope::Server)
        && let Some(message) = profile.scoped_signal_label(&signal.key, signal.scope)
    {
        signal.label_message = message;
    } else {
        culprit_model::redact::redact_message_with(&mut signal.label_message, &mut |_, _| {
            REDACTED_PLACEHOLDER.to_owned()
        });
    }
    if signal.label_message.is_translatable() {
        signal.label = signal.label_message.render();
    } else {
        if !signal.label.is_empty() {
            signal.label = "…".into();
        }
        signal.label_message = signal.label.clone().into();
    }
    if let Some(healthy) = &mut signal.healthy
        && !healthy.is_empty()
    {
        let explanation = crate::engines::native_spec_for_id(profile.id)
            .signal_rules()
            .iter()
            .find(|rule| rule.key == signal.key)
            .and_then(|rule| rule.explain);
        *healthy = explanation.map_or_else(|| "…".into(), |key| culprit_model::i18n::t(key, &[]));
    }
}

fn transaction_state(state: &mut Option<String>, profile: &Profile) {
    let states = crate::engines::native_spec_for_id(profile.id).transaction_states();
    keep_declared(state, states);
}

fn replica_status(replica: &mut Replica, profile: &Profile) {
    let names = crate::engines::native_spec_for_id(profile.id).replica_statuses(replica.role);
    keep_declared(&mut replica.state, names.states);
    keep_declared(&mut replica.sync, names.sync_modes);
    keep_declared(&mut replica.wal_status, names.wal_states);
    if let Some(error) = &mut replica.error
        && !error.is_empty()
    {
        *error = crate::t!("core.redact.replication_omitted");
    }
}

/// Keep foreign databases apart from the selected database and from one another.
/// With no workspace key, report-local row numbers keep distinct log files from
/// being combined. They are never custody keys or evidence of cross-scan equality.
pub(super) struct PressureLabels<'a, 's> {
    selected: &'a str,
    lookup: &'a StampLookup<'s>,
    detached: DetachedLabels,
}

impl PressureLabels<'_, '_> {
    pub(super) fn distinct(&mut self, kind: SensitiveKind, label: &str) -> String {
        if kind == SensitiveKind::DatabaseName && label.eq_ignore_ascii_case(self.selected) {
            return self.lookup.mask(kind, self.selected);
        }
        self.detached.distinct(kind, label, self.lookup)
    }

    fn database(&mut self, label: &mut Option<String>) {
        if let Some(name) = label {
            *name = self.distinct(SensitiveKind::DatabaseName, name);
        }
    }

    fn file(&mut self, file: &mut FileIo) {
        file.name = file
            .name_token
            .as_ref()
            .map_or_else(|| self.lookup.mask(SensitiveKind::FilePath, &file.name), |token| token.as_str().to_owned());
        self.database(&mut file.database);
        let valid = file.context.is_valid();
        if let Some(id) = &mut file.context.replica_id {
            // An invalid source must not acquire valid latency accounting by being masked.
            *id = if valid { self.distinct(SensitiveKind::Replica, id) } else { String::new() };
        }
        if let Some(at) = &mut file.stats_reset
            && !culprit_model::redact::is_valid_timestamp(at)
        {
            *at = self.distinct(SensitiveKind::Epoch, at);
        }
    }
}

pub(super) fn redact<'a, 's>(
    p: &mut Pressure,
    selected: &'a str,
    profile: &Profile,
    lookup: &'a StampLookup<'s>,
) -> PressureLabels<'a, 's> {
    let mut labels = PressureLabels { selected, lookup, detached: DetachedLabels::default() };
    if let Some(transaction) = &mut p.oldest_transaction {
        transaction.program = None;
        transaction.session = labels.distinct(transaction.holder.sensitive_kind(), &transaction.session);
        labels.database(&mut transaction.database);
        transaction_state(&mut transaction.state, profile);
    }
    for signal in &mut p.signals {
        redact_pressure_signal(signal, profile, lookup);
    }
    for file in &mut p.files {
        labels.file(file);
    }
    for replica in &mut p.replicas {
        replica.name = labels.distinct(SensitiveKind::Replica, &replica.name);
        labels.database(&mut replica.database);
        replica_status(replica, profile);
    }
    labels
}

#[cfg(test)]
mod tests {
    use super::{redact, visit};
    use crate::{FileIo, FileIoContext, FileKind, FileScope, OpenTransaction, SignalScope, SignalUnit};
    use culprit_model::resources::{Pressure, Replica, ReplicaRole, Signal, signal_id};
    use culprit_model::{REDACTED_PLACEHOLDER, SensitiveKind, StampLookup};

    #[test]
    fn published_signal_scope_and_explanation_are_derived_from_the_owner() {
        let marker = "private-scope-argument";
        let profile = &culprit_mssql_portable::PROFILE;
        for (scope, whole) in [(SignalScope::Sampled, "instance"), (SignalScope::SinceStartup, "server")] {
            let mut signal = Signal::new(
                signal_id::COMPILES_PER_BATCH,
                crate::message!("provider.mssql.signal.plans_compiled", whole = marker),
                4.0,
                SignalUnit::Percent,
                scope,
            );
            signal.measurement_scope = Some(culprit_model::MeasurementScope::Server);
            signal.healthy = Some(marker.into());
            super::redact_pressure_signal(&mut signal, profile, &StampLookup::unstamped());
            assert_eq!(signal.label, crate::t!("provider.mssql.signal.plans_compiled", whole = whole));
            assert_eq!(signal.healthy, Some(crate::t!("health.explain.compiles_per_batch")));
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
                let expected = owner.id() == crate::engine_ids::MSSQL && role == ReplicaRole::Replica;
                assert_eq!(replica.state.is_some(), expected);
                assert_eq!(replica.sync.is_some(), expected);
                assert_eq!(
                    replica.wal_status.is_some(),
                    owner.id() == crate::engine_ids::POSTGRES && role == ReplicaRole::Slot
                );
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
            write_operation: Some(crate::FileWriteOperation::Write),
        };
        let mut other = file.clone();
        other.database = Some(format!("{marker}-other"));
        let mut invalid = file.clone();
        invalid.context.replica_id = Some(format!("{marker}\n"));
        invalid.stats_reset = Some(marker.into());
        let mut signal = Signal::new(
            signal_id::CONNECTIONS,
            crate::message!("provider.postgres.signal.connections"),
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
        visit(&p, &mut |kind, value| {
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
        assert_eq!(p.signals[0].label, crate::t!("provider.postgres.signal.connections"));
        assert_eq!(p.signals[1].value, 23.0);
        let once = p.clone();
        redact(&mut p, REDACTED_PLACEHOLDER, profile, &StampLookup::shared());
        assert_eq!(once, p);
    }
}
