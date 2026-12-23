//! A single projection keeps source ordinals, coverage and native policy consistent across the snapshot.

use std::collections::HashSet;

use super::{Snapshot, SourceLabels};
use crate::{NativeSnapshotRedaction, NativeSourceVocabulary};
use culprit_check_kit::partition_tail::PartitionPolicy;
use culprit_model::sql::redact_scanned_sql;
use culprit_model::{Engine, RedactionStamps, StampLookup};
use culprit_portable_roster::BuiltinPlan;

mod fields;
mod observations;
mod pressure;
mod workload;

pub(super) fn redact_snapshot_with<E: From<culprit_model::Error>>(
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
    wait_rules: &'static culprit_protocol::wait_semantics::WaitRules,
    partition: Option<PartitionPolicy>,
    /// The database, schemas, tables, columns and indexes of the scan.
    names: HashSet<&'a str>,
    lookup: &'a StampLookup<'s>,
    labels: SourceLabels<'a, 's>,
}

fn names(scan: &Snapshot) -> HashSet<&str> {
    let tables = scan.tables.iter().flat_map(|table| [&table.schema, &table.name]);
    let columns = scan.columns.iter().map(|column| &column.name);
    let indexes = scan.indexes.iter().map(|index| &index.name);
    tables.chain(columns).chain(indexes).chain([&scan.server.database]).map(String::as_str).collect()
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
            wait_rules: native.wait_rules(),
            partition: crate::analysis::partition_tail::admitted(profile, native.catalog().partition_policy()),
            names: names(original),
            lookup,
            labels: SourceLabels::new(profile, vocabulary, native.samples(), native.record_profile(), lookup),
        }
    }

    fn project<E: From<culprit_model::Error>>(
        &mut self,
        shared: &mut Snapshot,
        redact_nested_plan: impl Fn(&BuiltinPlan) -> Result<BuiltinPlan, E>,
    ) -> Result<(), E> {
        self.workload(shared, &redact_nested_plan)?;
        self.resources_and_waits(shared);
        // Drop loose rows and reads that aren't valid, and record their gaps, before masking source coverage.
        self.withdraw_observations(shared);
        self.resource_counters(shared);
        self.coverage(shared);
        self.observations(shared);
        self.pressure_and_retention(shared);
        self.memory_grants(shared);
        self.replication(shared);
        self.fields(shared);
        Ok(())
    }

    // A snapshot's sql_mode cannot disable double-quote redaction. Other sessions may run without ANSI_QUOTES.
    fn statement(&self, text: &str) -> String {
        redact_scanned_sql(text, self.profile.grammar(), &|word| self.names.contains(word))
    }

    fn coverage(&mut self, shared: &mut Snapshot) {
        for note in &mut shared.notes {
            self.labels.note(note);
        }
        for source in &mut shared.sources {
            self.labels.outcome(source);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SnapshotShare;
    use crate::{NativeSnapshotRedaction, SharingGap};
    use culprit_model::StampLookup;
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
            _lookup: &StampLookup<'_>,
        ) -> Result<Vec<NativeCounterSet>, Vec<SharingGap>> {
            Err(vec![SharingGap {
                source: crate::source_id::RESOURCES,
                reason: culprit_model::message!("collection.invalid_source"),
            }])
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
