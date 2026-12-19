use super::{Snapshot, SnapshotShare};
use crate::redact::{
    connection_outcomes, pressure, redact_activity_context_for_sharing, replication, resources, wait_counters,
};
use crate::waits::PressureNative;
use culprit_model::{SensitiveKind, error::Result, i18n::Message};

/// An invalid original read leaves a coverage gap. No raw fields or partially redacted rows survive.
fn project_read<T>(
    shared: &mut Snapshot,
    field: impl FnOnce(&mut PressureNative) -> &mut Option<T>,
    source: &str,
    message: Message,
    redact: impl FnOnce(T) -> Result<T>,
) {
    let Some(pressure) = &mut shared.pressure else {
        return;
    };
    let slot = field(&mut pressure.native);
    if let Some(read) = slot.take() {
        match redact(read) {
            Ok(projected) => *slot = Some(projected),
            Err(_) => shared.record_unavailable_evidence(source, message),
        }
    }
}

fn admit_shared_evidence<T>(snapshot: &mut Snapshot, source: &str, message: Message, result: Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(_) => {
            snapshot.record_unavailable_evidence(source, message);
            None
        }
    }
}

impl SnapshotShare<'_, '_> {
    pub(super) fn resources_and_waits(&mut self, shared: &mut Snapshot) {
        let resources = std::mem::take(&mut shared.resources);
        shared.resources = admit_shared_evidence(
            shared,
            crate::source_id::RESOURCES,
            culprit_model::message!("collection.invalid_source"),
            resources::redact(resources, self.lookup),
        )
        .unwrap_or_default();

        project_read(
            shared,
            |native| &mut native.wait_counters,
            crate::source_id::WAITS,
            culprit_model::message!("view.wait_counters.invalid"),
            |read| {
                self.labels.try_read(|labels| wait_counters::redact(read, &self.original.server, self.lookup, labels))
            },
        );
    }

    pub(super) fn resource_counters(&self, shared: &mut Snapshot) {
        project_read(
            shared,
            |native| &mut native.instance_resources,
            culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE,
            culprit_model::message!("view.instance_resources.invalid"),
            |read| culprit_mssql::redact::redact_instance_resources(read, self.lookup),
        );
        let counters = shared.pressure.as_mut().and_then(|pressure| pressure.native.resource_counters.take());
        if let Some(counters) = counters {
            let (clerk_gap, error_source, error_message, result) =
                self.native.redact_snapshot_resource_counters(counters, self.profile, self.lookup);
            if let Some((source, message)) = clerk_gap {
                shared.record_unavailable_evidence(source, message);
            }
            let redacted = admit_shared_evidence(shared, error_source, error_message, result);
            if let Some(pressure) = &mut shared.pressure {
                pressure.native.resource_counters = redacted;
            }
        }
    }

    pub(super) fn log_rates_and_connections(&self, shared: &mut Snapshot) {
        project_read(
            shared,
            |native| &mut native.configured_log_rates,
            culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
            culprit_model::message!("view.configured_log_rates.invalid"),
            |mut read| {
                culprit_mssql::redact::redact_configured_log_rates(&mut read, self.lookup)?;
                Ok(read)
            },
        );
        project_read(
            shared,
            |native| &mut native.connection_outcomes,
            crate::source_id::SESSIONS,
            culprit_model::message!("view.connection_outcomes.invalid"),
            |read| connection_outcomes::redact(read, self.lookup),
        );
    }

    pub(super) fn pressure_and_retention(&mut self, shared: &mut Snapshot) {
        let Some(pressure) = &mut shared.pressure else {
            return;
        };
        let database = &self.original.server.database;
        let mut labels = pressure::redact(&mut pressure.base, database, self.profile, self.lookup);
        project_read(
            shared,
            |native| &mut native.retention,
            culprit_postgres_knowledge::retention::RetentionCoverage::SOURCE,
            culprit_model::message!("view.cleanup.invalid"),
            |retention| {
                let states = self.labels.transaction_states();
                self.labels.try_read(|sources| {
                    retention.redact_for_sharing(database, states, &mut |kind, value| match kind {
                        SensitiveKind::SourceName => sources.name(value),
                        _ => labels.distinct(kind, value),
                    })
                })
            },
        );
    }

    pub(super) fn memory_grants(&mut self, shared: &mut Snapshot) {
        let grammar = self.profile.grammar();
        project_read(
            shared,
            |native| &mut native.request_memory,
            crate::source_id::CURRENT_REQUEST_MEMORY,
            culprit_model::message!("view.request_memory.invalid_capture"),
            |mut grants| {
                grants.share_for_database(
                    &self.original.server.database,
                    &mut self.labels,
                    self.lookup,
                    |request| {
                        request.redact_for_grammar(grammar);
                        redact_activity_context_for_sharing(request, self.lookup);
                    },
                )?;
                Ok(grants)
            },
        );
        if let Some(pressure) = &mut shared.pressure {
            self.native.redact_snapshot_statement_grants(&mut pressure.native.grants, grammar, self.lookup);
        }
    }

    pub(super) fn replication(&mut self, shared: &mut Snapshot) {
        let issue = culprit_model::message!("view.replication.invalid");
        let gap_message = if self.labels.public_evidence_issue(crate::source_id::REPLICATION, Some(&issue)) {
            issue
        } else {
            culprit_model::message!("core.redact.collection_omitted")
        };

        project_read(
            shared,
            |native| &mut native.replication,
            crate::source_id::REPLICATION,
            gap_message,
            |read| self.labels.try_read(|labels| replication::redact(read, self.lookup, labels)),
        );
    }
}
