//! A single projection keeps source ordinals, coverage and native policy consistent across the snapshot.

use super::{Snapshot, SourceLabels, catalog, redact_wait_stat};
use culprit_model::redact::{
    redact_identity_with, redact_measurement_with, redact_native_identity, redact_reference, redact_resource_identity,
};
use culprit_model::sql::{redact_expression_for_grammar, redact_sql_for_grammar};
use culprit_model::{Engine, RedactionStamps, SensitiveKind, StampLookup};
use culprit_portable_roster::BuiltinPlan;

mod observations;
mod pressure;
mod workload;

pub(super) fn redact_snapshot_with<E>(
    snapshot: &Snapshot,
    owner: Engine,
    redact_nested_plan: impl Fn(&BuiltinPlan) -> Result<BuiltinPlan, E>,
) -> Result<Snapshot, E> {
    let mut shared = snapshot.clone();
    let stamps = shared.redaction_stamps.take().unwrap_or_default();
    let lookup = stamps.lookup();
    let profile = owner.spec();
    let mut projection = SnapshotShare {
        original: snapshot,
        profile,
        native: crate::native_spec(owner),
        lookup: &lookup,
        labels: SourceLabels::new(profile.id, &lookup),
    };

    // Withdraw original reads and record their gaps before masking source coverage.
    shared.withdraw_declared_originals_for_sharing();
    projection.original_workload(&mut shared);
    projection.resources_and_waits(&mut shared);
    projection.withdraw_observations(&mut shared);
    projection.resource_counters(&mut shared);
    projection.identity_and_coverage(&mut shared);
    projection.observations(&mut shared);
    projection.schema(&mut shared, owner);
    projection.baselines(&mut shared);
    if let Some(workload) = &mut shared.workload {
        projection.workload(workload, &redact_nested_plan)?;
    }
    projection.native.redact_snapshot_tuning(&mut shared.tuning, profile.grammar());
    projection.pressure_and_retention(&mut shared);
    projection.memory_grants(&mut shared);
    projection.replication(&mut shared);
    projection.server_and_catalog(&mut shared);
    shared.redaction_stamps = Some(RedactionStamps::shared());
    Ok(shared)
}

struct SnapshotShare<'a, 's> {
    original: &'a Snapshot,
    profile: &'static culprit_model::Profile,
    native: &'static dyn crate::engines::NativeEngineSpec,
    lookup: &'a StampLookup<'s>,
    labels: SourceLabels<'a, 's>,
}

impl SnapshotShare<'_, '_> {
    // A snapshot's sql_mode cannot disable double-quote redaction. Other sessions may run without ANSI_QUOTES.
    fn statement(&self, text: &str) -> String {
        redact_sql_for_grammar(text, self.profile.grammar())
    }

    fn identity_and_coverage(&mut self, shared: &mut Snapshot) {
        if let Some(identity) = &mut shared.identity {
            redact_identity_with(identity, self.lookup);
        }
        if let Some(population) = shared.options.as_mut().and_then(|options| options.workload_population.as_mut()) {
            redact_native_identity(population, self.lookup);
        }
        for note in &mut shared.notes {
            self.labels.note(note, self.profile.grammar());
        }
        for source in &mut shared.sources {
            self.labels.outcome(source);
        }
        for missing in &mut shared.server.missing {
            missing.reason.set(culprit_model::message!("core.redact.capability_omitted"));
            missing.fix = None;
            missing.action = None;
        }
        for failure in shared.log_failures_mut() {
            failure.statement = self.statement(&failure.statement);
        }
    }

    fn schema(&self, shared: &mut Snapshot, owner: Engine) {
        let grammar = self.profile.grammar();
        let precomputed_expiry = crate::analysis::partition_tail::for_sharing(owner, shared);
        for table in &mut shared.tables {
            culprit_model::redact::redact_partition_parent(&mut table.partition_of, grammar);
            table.definition = table.definition.as_deref().map(|text| self.statement(text));
            if let Some(storage) = &mut table.storage {
                // Never trust a stored PartitionExpiryFacts; only facts recomputed from unredacted tables survive.
                culprit_model::redact::redact_table_storage_partitions(storage, grammar);
            }
        }
        for (idx, facts) in precomputed_expiry {
            if let Some(storage) = shared.tables.get_mut(idx).and_then(|table| table.storage.as_mut()) {
                storage.partition_expiry = culprit_model::redact::sanitize_partition_expiry(&facts, grammar);
            }
        }
        for index in &mut shared.indexes {
            if let Some(owner) = index.contention.as_mut().and_then(|counters| counters.source_owner.as_mut()) {
                redact_resource_identity(owner, self.lookup);
            }
            culprit_check_kit::index_filter::redact_index_stat(
                &mut index.base,
                || self.original.queries().iter().map(|q| (q.id.as_str(), q.text.as_str())).collect(),
                grammar,
                self.lookup,
            );
        }
        for column in &mut shared.columns {
            column.default = column.default.as_deref().map(|expr| redact_expression_for_grammar(expr, grammar));
        }
    }

    fn baselines(&self, shared: &mut Snapshot) {
        for point in shared.contention_before.iter_mut().flat_map(|baseline| baseline.indexes.values_mut()) {
            if let Some(owner) = &mut point.source_owner {
                redact_resource_identity(owner, self.lookup);
            }
        }
        for point in shared
            .escalations_before
            .iter_mut()
            .flat_map(|baseline| baseline.tables.values_mut())
            .flat_map(|indexes| indexes.values_mut())
        {
            redact_resource_identity(&mut point.source_owner, self.lookup);
        }
        for reference in shared
            .escalations_before
            .iter_mut()
            .filter_map(|b| b.reference.as_mut())
            .chain(shared.contention_before.iter_mut().filter_map(|b| b.reference.as_mut()))
            .chain(shared.sizes_before.iter_mut().filter_map(|b| b.reference.as_mut()))
            .chain(shared.evictions_before.iter_mut().map(|b| &mut b.reference))
            .chain(shared.compilations_before.iter_mut().filter_map(|b| b.reference.as_mut()))
        {
            redact_reference(reference, self.lookup);
        }
        for counter in shared.counters_mut() {
            if let Some(reference) = counter.before.as_mut().and_then(|b| b.reference.as_mut()) {
                redact_reference(reference, self.lookup);
            }
        }
        if let Some(measurement) = shared.evictions_before.as_mut().map(|b| &mut b.measurement) {
            redact_measurement_with(measurement, self.lookup);
        }
        for wait in &mut shared.waits {
            redact_wait_stat(wait, self.profile);
        }
    }

    fn server_and_catalog(&self, shared: &mut Snapshot) {
        let profile = self.profile;
        for space in shared.spaces_mut() {
            culprit_model::redact::redact_space_usage(space, self.lookup);
        }
        for family in &mut shared.query_families {
            family.sample = self.statement(&family.sample);
        }
        if let Some(report) = &mut shared.deadlocks {
            culprit_model::redact::redact_deadlock_report(report, profile, || {
                culprit_model::t!("core.redact.deadlock_omitted")
            });
        }
        catalog::redact_namespaces(shared, profile.grammar(), self.lookup);
        catalog::redact_settings(shared, profile);
        shared.server.redact_banner(profile);
        shared.server.database = self.lookup.mask(SensitiveKind::DatabaseName, &shared.server.database);
    }
}
