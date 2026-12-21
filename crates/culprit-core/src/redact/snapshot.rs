//! A single projection keeps source ordinals, coverage and native policy consistent across the snapshot.

use super::{Snapshot, SourceLabels, catalog, wait_counters::WaitVocabulary};
use crate::{NativeSnapshotRedaction, NativeSourceVocabulary};
use culprit_check_kit::partition_tail::PartitionPolicy;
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
    SnapshotShare::new(snapshot, owner, &lookup).project(&mut shared, redact_nested_plan)?;
    shared.redaction_stamps = Some(RedactionStamps::shared());
    Ok(shared)
}

struct SnapshotShare<'a, 's> {
    original: &'a Snapshot,
    profile: &'static culprit_model::Profile,
    redaction: &'a dyn NativeSnapshotRedaction,
    vocabulary: &'static dyn NativeSourceVocabulary,
    waits: WaitVocabulary,
    partition: Option<PartitionPolicy>,
    lookup: &'a StampLookup<'s>,
    labels: SourceLabels<'a, 's>,
}

impl<'a, 's> SnapshotShare<'a, 's> {
    fn new(original: &'a Snapshot, owner: Engine, lookup: &'a StampLookup<'s>) -> Self {
        let profile = owner.spec();
        let native = crate::native_spec(owner);
        let vocabulary = native.source_vocabulary();
        Self {
            original,
            profile,
            redaction: native.snapshot_redaction(),
            vocabulary,
            waits: WaitVocabulary::new(native.wait_rules(), native.waits()),
            partition: crate::analysis::partition_tail::admitted(profile, native.catalog().partition_policy()),
            lookup,
            labels: SourceLabels::new(profile.id, vocabulary, native.record_profile(), lookup),
        }
    }

    fn project<E>(
        &mut self,
        shared: &mut Snapshot,
        redact_nested_plan: impl Fn(&BuiltinPlan) -> Result<BuiltinPlan, E>,
    ) -> Result<(), E> {
        // Withdraw original reads and record their gaps before masking source coverage.
        shared.withdraw_declared_originals_for_sharing();
        self.original_workload(shared);
        self.resources_and_waits(shared);
        self.withdraw_observations(shared);
        self.resource_counters(shared);
        self.identity_and_coverage(shared);
        self.observations(shared);
        self.schema(shared);
        self.baselines(shared);
        if let Some(workload) = &mut shared.workload {
            self.workload(workload, &redact_nested_plan)?;
        }
        self.redaction.tuning_advice(&mut shared.tuning, self.profile.grammar());
        self.pressure_and_retention(shared);
        self.memory_grants(shared);
        self.replication(shared);
        self.server_and_catalog(shared);
        Ok(())
    }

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

    fn schema(&self, shared: &mut Snapshot) {
        let grammar = self.profile.grammar();
        let precomputed_expiry = crate::analysis::partition_tail::for_sharing(self.partition, shared);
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
            self.waits.redact_stat(wait);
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
        catalog::redact_settings(shared, profile, self.vocabulary);
        shared.server.redact_banner(profile);
        shared.server.database = self.lookup.mask(SensitiveKind::DatabaseName, &shared.server.database);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SharedResourceCounters, SharingGap};
    use culprit_model::lookup_observer::observe_policy;
    use culprit_model::native_counters::NativeCounterSet;
    use culprit_portable_roster::{builtin_roster, engine_ids};

    #[test]
    fn sharing_uses_one_native_selection_for_labels_settings_and_all_wait_rows() {
        let roster = builtin_roster();
        let mut original = crate::analysis::waits::snapshot_with(engine_ids::MYSQL);
        original.observations.clear();
        original.workload = None;
        assert!(!original.settings.is_empty());
        assert!(!original.waits.is_empty());
        let snapshot = crate::test_support::snapshot(&roster, &original);
        let (shared, _, native, _) = observe_policy(|| crate::redact::redact_snapshot_in(&snapshot).unwrap());
        assert_eq!(native, 1);
        assert_eq!(shared.waits.len(), original.waits.len());
    }

    struct RejectCounters;

    impl NativeSnapshotRedaction for RejectCounters {
        fn resource_counters(
            &self,
            _counters: Vec<NativeCounterSet>,
            _profile: &culprit_model::Profile,
            _lookup: &StampLookup<'_>,
        ) -> SharedResourceCounters {
            SharedResourceCounters {
                withheld: None,
                counters: Err(SharingGap {
                    source: crate::source_id::RESOURCES,
                    reason: culprit_model::message!("collection.invalid_source"),
                }),
            }
        }
    }

    #[test]
    fn a_redaction_policy_can_reject_a_read_without_implementing_other_engine_services() {
        let roster = builtin_roster();
        let owner = roster.require(&engine_ids::MYSQL).unwrap();
        let mut original = crate::analysis::waits::snapshot_with(owner.id());
        original.pressure.get_or_insert_default().native.resource_counters = Some(Vec::new());
        let mut shared = original.clone();
        let stamps = shared.redaction_stamps.take().unwrap_or_default();
        let lookup = stamps.lookup();
        let mut projection =
            SnapshotShare { redaction: &RejectCounters, ..SnapshotShare::new(&original, owner, &lookup) };
        projection.project(&mut shared, |plan| crate::redact::redact_plan_in_roster(plan, &roster)).unwrap();
        assert!(original.pressure.unwrap().native.resource_counters.is_some());
        assert!(shared.pressure.unwrap().native.resource_counters.is_none());
        assert!(shared.sources.iter().any(|source| {
            source.source == crate::source_id::RESOURCES
                && source.state == culprit_model::coverage::SourceState::Unavailable
        }));
    }
}
