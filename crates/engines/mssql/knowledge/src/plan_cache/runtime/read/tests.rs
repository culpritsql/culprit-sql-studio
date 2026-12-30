//! A read of the cache holds what it measured and nothing else, and no other read holds that.
use super::*;
use crate::{
    dataset::MssqlDataset,
    own_scopes::tests::{Own, Read, member, saved},
};
use culprit_model::{MeasurementScope, StateSourceCoverage};
use culprit_protocol::{
    ObservedSourceId,
    own_rows::{StoredRow, test_support::SavedRow},
};

/// A plain capture of the dataset under this name.
fn named(dataset: DatasetFields<MssqlDataset>, name: &str, source: &str) -> Read {
    let sources = vec![StateSourceCoverage::observed(source.into(), 1, false)];
    Read { bare: true, ..saved(dataset, member(), name, sources) }
}

fn admits(capture: &Read, own: &Own, scope: MeasurementScope) -> bool {
    let source = ObservedSourceId(CacheRead::Runtime.source().into());
    let row = SavedRow { source, key: "statement".into(), scope, identity: None };
    let admitted = CacheRead::require_row(capture, Some(own), row.sample());
    if let Err(refused) = &admitted {
        let place = refused.diagnostic().and_then(|diagnostic| diagnostic.locator_in_test());
        assert_eq!(place, Some("telemetry.export.cached_sample_matches"));
    }
    admitted.is_ok()
}

#[test]
fn a_read_of_the_cache_holds_no_other_row() {
    let other = Own::ReadableSecondaryRecoveryScope;
    for read in [CacheRead::Runtime, CacheRead::Definitions, CacheRead::RetainedPlans] {
        let capture = named(read.dataset(), read.name(), read.source());
        assert!(!admits(&capture, &other, MeasurementScope::Database), "{read:?}");
    }
    let elsewhere = named(DatasetFields::Operational, CacheRead::Runtime.name(), CacheRead::Runtime.source());
    assert!(admits(&elsewhere, &other, MeasurementScope::Database), "this rule is only about the cache");
}
