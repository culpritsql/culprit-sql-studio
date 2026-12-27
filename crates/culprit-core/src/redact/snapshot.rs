//! A single projection keeps source ordinals, coverage and native policy consistent across the snapshot.

use std::collections::HashSet;

use super::{Snapshot, SourceLabels};
use culprit_check_kit::{own_policies::OwnPolicies, partition_tail::PartitionPolicy};
use culprit_model::Engine;
use culprit_model::plan::shown_text;
use culprit_model::redact::HiddenValues;
use culprit_model::sql::{redact_long_sql, redact_scanned_sql};
use culprit_portable_roster::BuiltinPlan;
use culprit_protocol::redact::ShareRows;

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
    SnapshotShare::new(snapshot, owner).project(&mut shared, redact_nested_plan)?;
    Ok(shared)
}

struct SnapshotShare<'a> {
    original: &'a Snapshot,
    profile: &'static culprit_model::Profile,
    own: &'static OwnPolicies,
    partition: Option<PartitionPolicy>,
    /// The database, schemas, tables, columns and indexes of the scan.
    names: HashSet<&'a str>,
    labels: SourceLabels,
    hidden: HiddenValues,
}

fn names(scan: &Snapshot) -> HashSet<&str> {
    let tables = scan.tables.iter().flat_map(|table| [&table.schema, &table.name]);
    let columns = scan.columns.iter().map(|column| &column.name);
    let indexes = scan.indexes.iter().map(|index| &index.name);
    tables.chain(columns).chain(indexes).chain([&scan.server.database]).map(String::as_str).collect()
}

impl<'a> SnapshotShare<'a> {
    fn new(original: &'a Snapshot, owner: Engine) -> Self {
        let profile = owner.spec();
        let own = crate::own_policies(&owner.id());
        Self {
            original,
            profile,
            own,
            partition: crate::analysis::partition_tail::admitted(profile, own.partitions),
            names: names(original),
            labels: SourceLabels::new(profile, own),
            hidden: HiddenValues::default(),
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
        self.measured_pressure(shared);
        self.replication(shared);
        self.fields(shared);
        Ok(())
    }

    // A snapshot's sql_mode cannot disable double-quote redaction. Other sessions may run without ANSI_QUOTES.
    fn statement(&self, text: &str) -> String {
        redact_scanned_sql(text, self.profile.grammar(), &|word| self.names.contains(word))
    }

    /// The text of a statement that is too long says so, as if its server had cut it.
    fn query_text(&self, text: &mut String, is_cut: &mut bool) {
        let shown = redact_long_sql(text, self.profile.grammar(), &|word| self.names.contains(word));
        *text = shown_text(&shown.text, shown.is_cut).into_owned();
        *is_cut |= shown.is_cut;
    }

    fn coverage(&mut self, shared: &mut Snapshot) {
        for note in &mut shared.notes {
            self.labels.note(note);
        }
        for source in &mut shared.sources {
            self.labels.outcome(source);
        }
        for closed in shared.closed.iter_mut().flat_map(|closed| &mut closed.sources) {
            self.labels.reason(&mut closed.reads);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SnapshotShare;
    use culprit_check_kit::own_policies::{CounterPolicy, CounterSharing, OwnPolicies};
    use culprit_model::lookup_observer::observe_policy;
    use culprit_portable_roster::{builtin_roster, engine_ids};
    use culprit_protocol::redact::SharingGap;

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
        assert_eq!(native, 1, "its answers are looked up once, however many rows there are");
        assert_eq!(shared.waits.len(), original.waits.len());
    }

    #[test]
    fn counters_that_their_engine_refuses_are_missing_from_the_copy_with_a_reason() {
        let roster = builtin_roster();
        let owner = roster.require(&engine_ids::MYSQL).unwrap();
        let mut original = crate::analysis::waits::snapshot_with(owner.id());
        original.pressure.get_or_insert_default().native.resource_counters = Some(Vec::new());
        let mut shared = original.clone();
        let refuse = |_| {
            let reason = culprit_model::message!("collection.invalid_source");
            Err(vec![SharingGap { source: crate::source_id::RESOURCES, reason }])
        };
        let projection = SnapshotShare::new(&original, owner);
        let counters = CounterPolicy { sharing: CounterSharing::Own(refuse), ..projection.own.counters };
        let own = Box::leak(Box::new(OwnPolicies { counters, ..*projection.own }));
        let mut projection = SnapshotShare { own, ..projection };
        projection.project(&mut shared, |plan| crate::redact::redact_plan_in_roster(plan, &roster)).unwrap();
        assert!(original.pressure.unwrap().native.resource_counters.is_some());
        assert!(shared.pressure.unwrap().native.resource_counters.is_none());
        assert!(shared.sources.iter().any(|source| {
            source.source == crate::source_id::RESOURCES
                && source.state == culprit_model::coverage::SourceState::Unavailable
        }));
    }
}
