//! Keyless traversal of every sensitive identity carried by a snapshot or baseline.
//! Workspace ingress uses this walker to stamp domain-separated HMAC tokens once at entry;
//! Core and Knowledge never hash sensitive labels.

use culprit_model::SensitiveKind;

use crate::facts::EngineFact;
use crate::model::SnapshotDraft as Snapshot;
use crate::telemetry::*;
use crate::{
    BaselineReference, ConnectionOutcomeSnapshot, DatabaseIdentity, DatabaseLocation, MeasurementContext,
    MeasurementSource, ResetMarker, ScanReference,
};

/// Canonical endpoint string shared by ingress stamping and sharing redaction.
pub(crate) fn canonical_server_endpoint(host: &str, port: u16) -> String {
    let canonical = host.trim().trim_end_matches('.').to_ascii_lowercase();
    format!("{canonical}:{port}")
}

/// Visit every sensitive `(kind, raw)` label in `snapshot` so workspace ingress stamps the exact set.
pub fn visit_snapshot_sensitive(snapshot: &Snapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(identity) = &snapshot.identity {
        visit_identity(identity, visit);
    }
    if let Some(population) = snapshot.options.as_ref().and_then(|options| options.workload_population.as_ref()) {
        visit_native_identity(population, visit);
    }
    for sample in &snapshot.resources {
        if let Some(measurement) = &sample.measurement {
            if let Some(replica_id) = &measurement.replica_id {
                visit(SensitiveKind::Replica, replica_id);
            }
            for metric in &measurement.metrics {
                visit(SensitiveKind::MetricName, &metric.key);
            }
        }
    }
    for source in &snapshot.sources {
        visit(SensitiveKind::SourceName, source.source.as_str());
    }
    if let Some(pressure) = &snapshot.pressure {
        for file in &pressure.files {
            visit(SensitiveKind::FilePath, &file.name);
        }
        for replica in &pressure.replicas {
            visit(SensitiveKind::Replica, &replica.name);
        }
        if let Some(waits) = &pressure.native.wait_counters {
            visit_wait_counters(waits, visit);
        }
        if let Some(instance) = &pressure.native.instance_resources
            && let ObservationReadContext::Native { context } = &instance.context
        {
            visit_read_context(context, visit);
        }
        if let Some(counters) = &pressure.native.resource_counters {
            for set in counters {
                visit_resource_counter_set(set, visit);
            }
        }
        if let Some(configured) = &pressure.native.configured_log_rates {
            visit_read_context(&configured.context, visit);
            if let Some(point) = &configured.observation {
                visit(SensitiveKind::Incarnation, &point.database_incarnation);
            }
        }
        if let Some(connections) = &pressure.native.connection_outcomes {
            visit_connection_outcomes(connections, visit);
        }
        if let Some(grants) = &pressure.native.request_memory {
            visit_read_context(&grants.context, visit);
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

/// Visit every sensitive identity carried by a baseline reference.
pub fn visit_baseline_sensitive(reference: &BaselineReference, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_reference(&reference.scan, visit);
    if let Some(measurement) = &reference.measurement {
        visit_measurement(measurement, visit);
    }
}

pub(crate) fn visit_identity(identity: &DatabaseIdentity, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    match &identity.location {
        DatabaseLocation::Server { host, port, instance } => {
            if !host.trim().is_empty() {
                visit(SensitiveKind::HostEndpoint, &canonical_server_endpoint(host, *port));
            }
            if let Some(instance) = instance {
                visit(SensitiveKind::Node, instance);
            }
        }
        DatabaseLocation::Socket { directory, port } => {
            if !directory.is_empty() {
                visit(SensitiveKind::SocketEndpoint, &format!("{directory}:{port}"));
            }
        }
        DatabaseLocation::File { path } if !path.is_empty() => visit(SensitiveKind::FilePath, path),
        _ => {}
    }
    if let Some(incarnation) = &identity.incarnation {
        visit(SensitiveKind::Incarnation, incarnation);
    }
}

pub(crate) fn visit_resource_identity(identity: &SharedResourceIdentity, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_native_identity(&identity.namespace, visit);
    visit_native_identity(&identity.native, visit);
}

pub(crate) fn visit_native_identity(identity: &NativeIdentity, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::NativeIdentity, &identity.id);
    visit_native_qualifiers(identity, visit);
}

pub(crate) fn visit_native_qualifiers(identity: &NativeIdentity, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    for value in identity.qualifiers.values() {
        visit(SensitiveKind::NativeQualifierValue, value);
    }
}

pub(crate) fn visit_target(target: &CollectionTarget, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    match target {
        CollectionTarget::Database(identity) => visit_identity(identity, visit),
        CollectionTarget::Shared(identity) => visit_resource_identity(identity, visit),
        CollectionTarget::ConfiguredConnection(identity) => visit(SensitiveKind::ConnectionName, &identity.name),
    }
}

pub(crate) fn visit_partition(partition: &SourcePartition, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let SourcePartition::InstanceLocal { member, epoch } = partition {
        if let Some(member) = member {
            visit_resource_identity(member, visit);
        }
        if let Some(epoch) = epoch {
            visit(SensitiveKind::Epoch, epoch);
        }
    }
}

pub(crate) fn visit_read_context(context: &NativeReadContext, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_target(&context.target, visit);
    visit_partition(&context.partition, visit);
}

pub(crate) fn visit_measurement(measurement: &MeasurementContext, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_identity(&measurement.database, visit);
    if let Some(population) = &measurement.population {
        visit_native_identity(population, visit);
    }
    if let MeasurementSource::Named(source) = &measurement.source {
        visit_scope(source, visit);
    }
}

pub(crate) fn visit_reference(reference: &ScanReference, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(id) = &reference.id {
        visit(SensitiveKind::ScanId, id);
    }
    if let Some(database) = &reference.database {
        visit_identity(database, visit);
    }
}

pub(crate) fn visit_scope(text: &str, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    let mut rest = text;
    while let Some((at, label)) = ["node ", "role "]
        .into_iter()
        .filter_map(|label| rest.find(label).map(|at| (at, label)))
        .min_by_key(|(at, _)| *at)
    {
        let boundary = rest[..at].chars().next_back().is_none_or(|c| !c.is_alphanumeric() && c != '_');
        rest = &rest[at + label.len()..];
        let end = rest
            .bytes()
            .take_while(|b| if label == "node " { b.is_ascii_hexdigit() || *b == b'-' } else { b.is_ascii_digit() })
            .count();
        let value = &rest[..end];
        if boundary && label == "node " && value.replace('-', "").len() == 32 {
            visit(SensitiveKind::Node, value);
        }
        rest = &rest[end..];
    }
}

pub(crate) fn visit_scoped_message(message: &crate::i18n::Message, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    use crate::i18n::{Message, MessageValue};
    match message {
        Message::Text { text } => visit_scope(text, visit),
        Message::Sequence { messages, .. } => {
            for message in messages {
                visit_scoped_message(message, visit);
            }
        }
        Message::Catalog { arguments, .. } => {
            for (name, value) in arguments {
                match value {
                    MessageValue::Text(text) if name == "node" && !text.is_empty() => visit(SensitiveKind::Node, text),
                    MessageValue::Message(message) => visit_scoped_message(message, visit),
                    _ => {}
                }
            }
        }
    }
}

fn visit_localized_text(text: &crate::LocalizedText, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_scoped_message(&text.message(), visit);
}

pub(crate) fn visit_if_path(value: &str, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if value.contains(['/', '\\']) {
        visit(SensitiveKind::FilePath, value);
    }
}

pub(crate) fn visit_page_target(target: &MappedPageTarget, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let PageTargetScope::SharedResource { context } = &target.scope {
        visit_read_context(context, visit);
    }
    visit(SensitiveKind::NativeIdentity, &target.database.id);
    for (key, value) in &target.database.qualifiers {
        let kind = if key == "instance_epoch" { SensitiveKind::Epoch } else { SensitiveKind::NativeQualifierValue };
        visit(kind, value);
    }
    visit_native_identity(&target.file, visit);
    if let Some(object) = &target.object {
        visit_native_qualifiers(&object.native, visit);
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

fn visit_resource_counter_set(sample: &NativeCounterSet, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_native_identity(&sample.identity, visit);
    for key in sample.identity.qualifiers.keys() {
        visit(SensitiveKind::NativeQualifierKey, key);
    }
    for ratio in &sample.ratios {
        if let Some(numerator) = &ratio.numerator {
            visit(SensitiveKind::CounterKey, numerator);
        }
        if let Some(base) = &ratio.base {
            visit(SensitiveKind::CounterKey, base);
        }
    }
    for counter in &sample.counters {
        visit(SensitiveKind::CounterKey, &counter.key);
        visit(SensitiveKind::CounterObject, &counter.native_object);
        visit(SensitiveKind::CounterName, &counter.native_name);
        if let Some(instance) = &counter.native_instance {
            visit(SensitiveKind::CounterInstance, instance);
        }
        if let Some(native_type) = &counter.native_type {
            visit(SensitiveKind::CounterType, native_type);
        }
        if let ResetMarker::Generation(generation) = &counter.reset {
            visit(SensitiveKind::ResetGeneration, generation);
        }
    }
    for gap in &sample.ratio_gaps {
        visit(SensitiveKind::CounterKey, &gap.key);
        visit(SensitiveKind::CounterObject, &gap.native_object);
        visit(SensitiveKind::CounterName, &gap.native_name);
        if let Some(instance) = &gap.native_instance {
            visit(SensitiveKind::CounterInstance, instance);
        }
    }
    for (key, value) in &sample.properties {
        visit(SensitiveKind::PropertyKey, key);
        visit(SensitiveKind::PropertyValue, value);
    }
}

pub(crate) fn visit_connection_outcomes(read: &ConnectionOutcomeSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_target(&read.target, visit);
    if let ObservationReadContext::Native { context } = &read.context {
        visit_read_context(context, visit);
    }
    for source in &read.sources {
        visit(SensitiveKind::SourceName, &source.source);
    }
    for row in &read.observations {
        visit(SensitiveKind::SourceName, &row.source);
        visit_native_identity(&row.counters.identity, visit);
        for key in row.counters.identity.qualifiers.keys() {
            visit(SensitiveKind::NativeQualifierKey, key);
        }
        for (key, value) in &row.counters.properties {
            visit(SensitiveKind::PropertyKey, key);
            visit(SensitiveKind::PropertyValue, value);
        }
        for counter in &row.counters.counters {
            visit(SensitiveKind::CounterKey, &counter.key);
            visit(SensitiveKind::CounterObject, &counter.native_object);
            visit(SensitiveKind::CounterName, &counter.native_name);
            if let Some(instance) = &counter.native_instance {
                visit(SensitiveKind::CounterInstance, instance);
            }
            if let Some(native_type) = &counter.native_type {
                visit(SensitiveKind::CounterType, native_type);
            }
            if let ResetMarker::Generation(generation) = &counter.reset {
                visit(SensitiveKind::ResetGeneration, generation);
            }
        }
    }
}

pub(crate) fn visit_statement_work(read: &StatementCounterSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::SourceName, &read.source);
    if let Some(context) = &read.context {
        visit_read_context(context, visit);
    }
    for row in &read.observations {
        if let crate::ObservationBody::StatementCounters(sample) = &row.body {
            if let Some(member) = &sample.member {
                visit_resource_identity(member, visit);
            }
            visit(SensitiveKind::QueryId, &sample.identity.query_id);
            for value in sample.identity.qualifiers.values() {
                visit(SensitiveKind::NativeQualifierValue, value);
            }
        }
    }
}

fn visit_replication(read: &ReplicationSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    let observation = read.context.clone().into_observation();
    if let ObservationReadContext::Native { context } = &observation {
        visit_read_context(context, visit);
    }
    for row in &read.observations {
        match &row.fact {
            ReplicationFact::Engine(fact) => fact.visit_replication_sensitive(visit),
            ReplicationFact::Native(sample) => {
                let row_kind = sample.measurements.properties.get("kind").map(String::as_str);
                visit(SensitiveKind::NativeIdentity, &sample.measurements.identity.id);
                for (key, value) in &sample.measurements.identity.qualifiers {
                    visit(super::replication::native_qualifier_kind(row_kind, key), value);
                }
                for (key, value) in &sample.measurements.properties {
                    visit(SensitiveKind::PropertyKey, key);
                    if !value.is_empty() {
                        visit(super::replication::property_value_kind(row_kind, key), value);
                    }
                }
                for counter in &sample.measurements.counters {
                    visit(SensitiveKind::CounterKey, &counter.key);
                    visit(SensitiveKind::CounterObject, &counter.native_object);
                    visit(SensitiveKind::CounterName, &counter.native_name);
                    if let Some(instance) = &counter.native_instance {
                        visit(SensitiveKind::CounterInstance, instance);
                    }
                    if let Some(native_type) = &counter.native_type {
                        visit(SensitiveKind::CounterType, native_type);
                    }
                    if let ResetMarker::Generation(generation) = &counter.reset {
                        visit(SensitiveKind::ResetGeneration, generation);
                    }
                }
                if let Some(session) = &sample.session {
                    visit(SensitiveKind::SessionId, &session.id);
                    visit(SensitiveKind::SessionGeneration, &session.generation);
                }
                if let Some(id) = &sample.unresolved_session_id {
                    visit(SensitiveKind::SessionId, id);
                }
                if let Some(slot) = &sample.slot_name {
                    visit(SensitiveKind::ReplicationSlot, slot);
                }
            }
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
