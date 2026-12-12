//! Keyless traversal of every sensitive identity carried by a Core snapshot.
//! Workspace ingress uses this walker to stamp domain-separated HMAC tokens once at entry;
//! Core and Knowledge never hash sensitive labels.

use culprit_model::SensitiveKind;
pub(crate) use culprit_model::redact::{
    visit_baseline_sensitive, visit_identity, visit_if_path, visit_localized_text, visit_measurement,
    visit_native_identity, visit_native_replication_sample, visit_reference, visit_resource_counter_set,
    visit_resource_identity, visit_resource_measurement_fields, visit_scope,
};
pub(crate) use culprit_protocol::redact::{
    visit_partition, visit_read_context, visit_statement_counter_sample, visit_target,
};

use crate::facts::EngineFact;
use crate::model::SnapshotDraft as Snapshot;
use crate::telemetry::*;
use crate::{ConnectionOutcomeSnapshot, ResetMarker};

/// Visit every sensitive `(kind, raw)` label in `snapshot` so workspace ingress stamps the exact set.
pub fn visit_snapshot_sensitive(snapshot: &Snapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(identity) = &snapshot.identity {
        visit_identity(identity, visit);
    } else {
        visit(SensitiveKind::DatabaseName, &snapshot.server.database);
    }
    if let Some(population) = snapshot.options.as_ref().and_then(|options| options.workload_population.as_ref()) {
        visit_native_identity(population, visit);
    }
    for sample in &snapshot.resources {
        if let Some(measurement) = &sample.measurement {
            visit_resource_measurement_fields(measurement.replica_id.as_deref(), &measurement.metrics, visit);
        }
    }
    for source in &snapshot.sources {
        visit(SensitiveKind::SourceName, source.source.as_str());
    }
    for note in &snapshot.notes {
        visit(SensitiveKind::SourceName, &note.collector);
    }
    if let Some(pressure) = &snapshot.pressure {
        super::pressure::visit(&pressure.base, visit);
        if let Some(retention) = &pressure.native.retention {
            retention.visit_sensitive(visit);
        }
        if let Some(waits) = &pressure.native.wait_counters {
            visit_wait_counters(waits, visit);
        }
        if let Some(instance) = &pressure.native.instance_resources {
            culprit_mssql::redact::visit_instance_resources(instance, visit);
        }
        if let Some(counters) = &pressure.native.resource_counters {
            for set in counters {
                visit_resource_counter_set(set, visit);
            }
        }
        if let Some(configured) = &pressure.native.configured_log_rates {
            culprit_mssql::redact::visit_configured_log_rates(configured, visit);
        }
        if let Some(connections) = &pressure.native.connection_outcomes {
            visit_connection_outcomes(connections, visit);
        }
        if let Some(grants) = &pressure.native.request_memory {
            visit_read_context(&grants.context, visit);
            for row in &grants.observations {
                if let Some(request) = &row.request {
                    visit_activity_context(request, visit);
                }
            }
        }
        for read in &pressure.native.grants {
            visit_target(&read.description.target, visit);
            visit_partition(&read.description.partition, visit);
            visit(SensitiveKind::ObservationId, &read.capture.observation_id);
        }
        if let Some(replication) = &pressure.native.replication {
            visit_replication(replication, visit);
        }
    }
    for obs in &snapshot.observations {
        visit_observation(obs, visit);
        if let crate::ObservationBody::Engine(fact) = &obs.body {
            fact.visit_sensitive(visit);
        }
    }
    if let Some(read) = snapshot.statement_work() {
        visit_statement_work(read, visit);
    }
    if let Some(context) = snapshot.compilations_before.as_ref().and_then(|baseline| baseline.context.as_ref()) {
        visit_read_context(context, visit);
    }
    if let Some(evidence) = snapshot.maintenance_progress() {
        visit_read_context(&evidence.context, visit);
        if let Some(focus) = &evidence.result.focus {
            visit_activity_context(&focus.original, visit);
            visit_target(&focus.target, visit);
            visit_partition(&focus.partition, visit);
            visit(SensitiveKind::Epoch, &focus.epoch);
            visit_native_identity(&focus.statement_identity, visit);
        }
        for row in &evidence.observations {
            if let Some(statement) = row.body.engine_fact().and_then(EngineFact::maintenance_statement) {
                visit_native_identity(statement, visit);
            }
        }
    }
    for index in &snapshot.indexes {
        if let Some(owner) = index.contention.as_ref().and_then(|counters| counters.source_owner.as_ref()) {
            visit_resource_identity(owner, visit);
        }
        if let Some(facts) = &index.filter_facts {
            visit(SensitiveKind::FilterFingerprint, &facts.fingerprint);
        } else if let Some(filter) = &index.filter {
            visit(SensitiveKind::FilterFingerprint, filter);
        }
    }
    for point in snapshot.contention_before.iter().flat_map(|baseline| baseline.indexes.values()) {
        if let Some(owner) = &point.source_owner {
            visit_resource_identity(owner, visit);
        }
    }
    for point in snapshot
        .escalations_before
        .iter()
        .flat_map(|baseline| baseline.tables.values())
        .flat_map(|indexes| indexes.values())
    {
        visit_resource_identity(&point.source_owner, visit);
    }
    for reference in snapshot
        .escalations_before
        .iter()
        .filter_map(|b| b.reference.as_ref())
        .chain(snapshot.contention_before.iter().filter_map(|b| b.reference.as_ref()))
        .chain(snapshot.sizes_before.iter().filter_map(|b| b.reference.as_ref()))
        .chain(snapshot.evictions_before.iter().filter_map(|b| b.reference.as_ref()))
        .chain(snapshot.compilations_before.iter().filter_map(|b| b.reference.as_ref()))
    {
        visit_reference(reference, visit);
    }
    for counter in snapshot.counters() {
        if let Some(reference) = counter.before.as_ref().and_then(|b| b.reference.as_ref()) {
            visit_reference(reference, visit);
        }
    }
    if let Some(measurement) = snapshot.evictions_before.as_ref().and_then(|b| b.measurement.as_ref()) {
        visit_measurement(measurement, visit);
    }
    if let Some(w) = &snapshot.workload {
        if let Some(population) = &w.population {
            visit_native_identity(population, visit);
        }
        visit_scope(&w.source, visit);
        if let Some(counters) = &w.counter_set {
            for node in counters.members.keys() {
                visit(SensitiveKind::Node, node);
            }
        }
        for reference in &w.history_inputs {
            visit_baseline_sensitive(reference, visit);
        }
        for q in &w.queries {
            if let Some(resources) = q.costs.as_ref().and_then(|c| c.clickhouse.as_ref()) {
                resources.visit_sensitive(visit);
            }
            if let Some(history) = &q.plan_history {
                visit_localized_text(&history.source, visit);
                visit_localized_text(&history.note, visit);
            }
        }
    }
    for space in snapshot.spaces() {
        visit_if_path(&space.name, visit);
        for part in &space.parts {
            visit_if_path(&part.name, visit);
        }
    }
}

pub(crate) fn visit_activity_context(observation: &ActivityObservation, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    culprit_model::redact::visit_database_name(observation.database.as_deref(), visit);
    if let Some(native) = observation.session_context.as_deref().and_then(|session| session.native.as_deref()) {
        native.visit_sensitive(visit);
    }
}

pub(crate) fn visit_observation(observation: &crate::Observation, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::SourceName, &observation.source);
    if observation.body.has_provider_sample_key() && !observation.key.is_empty() {
        visit(SensitiveKind::ObservationId, &observation.key);
    }
    if let Some(coverage) = &observation.coverage {
        visit(SensitiveKind::SourceName, &coverage.source);
    }
}

fn visit_wait_counters(read: &WaitCounterSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(ObservationReadContext::Native { context }) = &read.context {
        visit_read_context(context, visit);
    }
    for source in &read.sources {
        visit(SensitiveKind::SourceName, &source.source);
    }
    for row in &read.observations {
        visit(SensitiveKind::SourceName, &row.source);
        visit(SensitiveKind::WaitType, &row.wait_type);
        if let ResetMarker::Generation(generation) = &row.reset {
            visit(SensitiveKind::ResetGeneration, generation);
        }
    }
}

pub(crate) fn visit_connection_outcomes(read: &ConnectionOutcomeSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    culprit_protocol::redact::visit_connection_outcomes(
        &read.target,
        &read.context,
        &read.sources,
        &read.observations,
        visit,
    );
}

pub(crate) fn visit_statement_work(read: &StatementCounterSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::SourceName, &read.source);
    if let Some(context) = &read.context {
        visit_read_context(context, visit);
    }
    for row in &read.observations {
        visit_observation(row, visit);
        if let crate::ObservationBody::StatementCounters(sample) = &row.body {
            visit_statement_counter_sample(sample, visit);
        }
    }
}

fn visit_replication(read: &ReplicationSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    let observation = read.context.clone().into_observation();
    if let ObservationReadContext::Native { context } = &observation {
        visit_read_context(context, visit);
    }
    for source in &read.sources {
        visit(SensitiveKind::SourceName, &source.source);
    }
    for row in &read.observations {
        visit(SensitiveKind::SourceName, &row.source);
        match &row.fact {
            ReplicationFact::Engine(fact) => fact.visit_replication_sensitive(visit),
            ReplicationFact::Native(sample) => visit_native_replication_sample(sample, visit),
        }
    }
}

#[cfg(test)]
pub(crate) mod test_stamps {
    use super::{Snapshot, visit_snapshot_sensitive};
    use culprit_model::{RedactionStamps, RedactionToken, SensitiveKind};
    use std::collections::BTreeMap;

    /// Assign sequential synthetic tokens (`redacted-000...0001`, ...) without hashing so Core unit
    /// tests can exercise stamped redaction walks without depending on `culprit-workspace` or `sha2`.
    #[derive(Default)]
    pub(crate) struct SequentialStamper {
        entries: BTreeMap<(SensitiveKind, String), RedactionToken>,
        next: u64,
    }

    impl SequentialStamper {
        pub(crate) fn record(&mut self, kind: SensitiveKind, raw: &str) -> RedactionToken {
            if let Some(existing) = self.entries.get(&(kind, raw.to_owned())) {
                return existing.clone();
            }
            self.next += 1;
            let token = RedactionToken::parse(&format!("redacted-{:064x}", self.next))
                .expect("sequential hex produces a canonical redaction token");
            self.entries.insert((kind, raw.to_owned()), token.clone());
            token
        }

        pub(crate) fn finish(self) -> RedactionStamps {
            RedactionStamps::from_entries(self.entries)
        }
    }

    pub(crate) fn stamp_snapshot(snapshot: &mut Snapshot) {
        if snapshot.redaction_stamps.as_ref().is_some_and(RedactionStamps::is_already_shared) {
            return;
        }
        let mut stamper = SequentialStamper::default();
        visit_snapshot_sensitive(snapshot, &mut |kind, raw| {
            stamper.record(kind, raw);
        });
        if let Some(pressure) = &mut snapshot.pressure {
            for file in &mut pressure.files {
                if file.name_token.is_none() {
                    file.name_token = Some(stamper.record(SensitiveKind::FilePath, &file.name));
                }
            }
        }
        for space in snapshot.spaces_mut() {
            if space.name.contains(['/', '\\']) && space.name_token.is_none() {
                space.name_token = Some(stamper.record(SensitiveKind::FilePath, &space.name));
            }
            for part in &mut space.parts {
                if part.name.contains(['/', '\\']) && part.name_token.is_none() {
                    part.name_token = Some(stamper.record(SensitiveKind::FilePath, &part.name));
                }
            }
        }
        snapshot.redaction_stamps = Some(stamper.finish());
    }

    pub(crate) fn stamps_for(visit_fn: impl FnOnce(&mut dyn FnMut(SensitiveKind, &str))) -> RedactionStamps {
        let mut stamper = SequentialStamper::default();
        visit_fn(&mut |kind, raw| {
            stamper.record(kind, raw);
        });
        stamper.finish()
    }
}
