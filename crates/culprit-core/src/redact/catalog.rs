//! Catalog projections for shared snapshots.

use super::{GrammarProfile, Snapshot, StampLookup};

pub(super) fn redact_namespaces(snapshot: &mut Snapshot, grammar: &GrammarProfile, lookup: &StampLookup<'_>) {
    let schemas = snapshot
        .tables
        .iter_mut()
        .map(|t| &mut t.schema)
        .chain(snapshot.columns.iter_mut().map(|c| &mut c.schema))
        .chain(snapshot.indexes.iter_mut().map(|i| &mut i.schema))
        .chain(snapshot.foreign_keys.iter_mut().flat_map(|k| [&mut k.schema, &mut k.ref_schema]))
        .chain(snapshot.missing_indexes.iter_mut().map(|m| &mut m.schema))
        .chain(snapshot.statistics.iter_mut().map(|s| &mut s.schema))
        .chain(snapshot.constraints.iter_mut().map(|c| &mut c.schema))
        .chain(snapshot.histograms.iter_mut().flatten().map(|h| &mut h.schema));
    culprit_model::redact::redact_catalog_schema_names(grammar, lookup, schemas);
}

pub(super) fn redact_settings(snapshot: &mut Snapshot, profile: &culprit_model::Profile) {
    if snapshot.settings.is_empty() {
        return;
    }
    let native = crate::engines::native_spec_for_id(profile.id);
    culprit_model::redact::redact_catalog_settings(&mut snapshot.settings, profile, |scope, name| {
        native.recognizes_public_setting(scope, name)
    });
}
