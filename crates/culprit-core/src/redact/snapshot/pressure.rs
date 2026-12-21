use super::{Snapshot, SnapshotShare};
use crate::redact::{connection_outcomes, pressure, redact_activity_context_for_sharing, replication, resources};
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

impl SnapshotShare<'_, '_> {
    pub(super) fn resources_and_waits(&mut self, shared: &mut Snapshot) {
        let resources = std::mem::take(&mut shared.resources);
        match resources::redact(resources, self.lookup) {
            Ok(masked) => shared.resources = masked,
            Err(_) => shared.record_unavailable_evidence(
                crate::source_id::RESOURCES,
                culprit_model::message!("collection.invalid_source"),
            ),
        }

        project_read(
            shared,
            |native| &mut native.wait_counters,
            crate::source_id::WAITS,
            culprit_model::message!("view.wait_counters.invalid"),
            |read| {
                self.labels.try_read(|labels| self.waits.redact_counters(read, self.profile.id, self.lookup, labels))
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
        let Some(pressure) = &mut shared.pressure else { return };
        let Some(counters) = pressure.native.resource_counters.take() else { return };
        let projected = self.redaction.resource_counters(counters, self.profile, self.lookup);
        let failure = match projected.counters {
            Ok(masked) => {
                pressure.native.resource_counters = Some(masked);
                None
            }
            Err(gap) => Some(gap),
        };
        for gap in [projected.withheld, failure].into_iter().flatten() {
            shared.record_unavailable_evidence(gap.source, gap.reason);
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
        let mut labels = pressure::redact(&mut pressure.base, database, self.profile, self.vocabulary, self.lookup);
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
            self.redaction.statement_grants(&mut pressure.native.grants, grammar, self.lookup);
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
