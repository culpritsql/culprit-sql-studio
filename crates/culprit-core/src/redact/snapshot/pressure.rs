use super::{Snapshot, SnapshotShare};
use crate::redact::{connection_outcomes, pressure, redact_activity_context_for_sharing, replication, resources};
use crate::waits::PressureNative;
use culprit_model::{error::Result, i18n::Message, own_facts::ShareRead};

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

impl SnapshotShare<'_> {
    /// The engine that makes the read says what a shared copy of it shows and when there is none.
    fn own_read<T: ShareRead>(&self, shared: &mut Snapshot, field: impl FnOnce(&mut PressureNative) -> &mut Option<T>) {
        project_read(shared, field, T::SOURCE, T::refusal(), |read| read.share(&self.original.server.database));
    }

    pub(super) fn resources_and_waits(&self, shared: &mut Snapshot) {
        let resources = std::mem::take(&mut shared.resources);
        match resources::redact(resources) {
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
            |read| culprit_protocol::redact::redact_wait_counters(read, self.profile.id, self.own.wait_rules),
        );
    }

    pub(super) fn resource_counters(&self, shared: &mut Snapshot) {
        self.own_read(shared, |native| &mut native.instance_resources);
        let Some(pressure) = &mut shared.pressure else { return };
        let Some(counters) = pressure.native.resource_counters.take() else { return };
        match self.redaction.resource_counters(counters, self.own.counters.known_property) {
            Ok(cleaned) => pressure.native.resource_counters = Some(cleaned),
            Err(gaps) => {
                for gap in gaps {
                    shared.record_unavailable_evidence(gap.source, gap.reason);
                }
            }
        }
    }

    pub(super) fn log_rates_and_connections(&self, shared: &mut Snapshot) {
        self.own_read(shared, |native| &mut native.configured_log_rates);
        project_read(
            shared,
            |native| &mut native.connection_outcomes,
            crate::source_id::SESSIONS,
            culprit_model::message!("view.connection_outcomes.invalid"),
            connection_outcomes::redact,
        );
    }

    pub(super) fn pressure_and_retention(&self, shared: &mut Snapshot) {
        let Some(pressure) = &mut shared.pressure else {
            return;
        };
        let database = &self.original.server.database;
        pressure::redact(&mut pressure.base, database, self.profile, self.own);
        self.own_read(shared, |native| &mut native.retention);
    }

    pub(super) fn memory_grants(&self, shared: &mut Snapshot) {
        let grammar = self.profile.grammar();
        project_read(
            shared,
            |native| &mut native.request_memory,
            crate::source_id::CURRENT_REQUEST_MEMORY,
            culprit_model::message!("view.request_memory.invalid_capture"),
            |mut grants| {
                grants.share_for_database(&self.original.server.database, |request| {
                    request.redact_for_grammar(grammar);
                    redact_activity_context_for_sharing(request);
                })?;
                Ok(grants)
            },
        );
        if let Some(pressure) = &mut shared.pressure {
            self.redaction.statement_grants(&mut pressure.native.grants, grammar);
        }
    }

    pub(super) fn replication(&self, shared: &mut Snapshot) {
        let known = self.own.replication.as_ref().and_then(|own| own.known_property);
        project_read(
            shared,
            |native| &mut native.replication,
            crate::source_id::REPLICATION,
            culprit_model::message!("view.replication.invalid"),
            |read| replication::redact(read, |name| known.is_some_and(|known| known(name))),
        );
    }
}
