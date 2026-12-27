//! A read of the cache holds what it measured and nothing else, and no other read holds that.
use super::*;
use crate::{
    dataset::MssqlDataset,
    own_scopes::tests::{Own, Read, member, saved},
    plan_cache::reads::grants,
};
use culprit_model::{MeasurementScope, StateSourceCoverage};
use culprit_protocol::{
    ObservedSourceId,
    own_rows::{StoredRow, test_support::SavedRow},
};

fn grants_of_one_statement() -> Own {
    let grants = grants::decode(&grants::fixture::row(), &grants::fixture::layout()).unwrap();
    Own::MssqlStatementGrants(Box::new(grants))
}

/// A plain capture of the dataset under the name of `read`.
fn capture(dataset: DatasetFields<MssqlDataset>, read: CacheRead) -> Read {
    let sources = vec![StateSourceCoverage::observed(read.source().into(), 1, false)];
    Read { bare: true, ..saved(dataset, member(), read.name(), sources) }
}

fn admits(capture: &Read, own: &Own, scope: MeasurementScope) -> bool {
    let source = ObservedSourceId(CacheRead::StatementGrants.source().into());
    let row = SavedRow { source, key: "statement".into(), scope, identity: None };
    let admitted = CacheRead::require_row(capture, Some(own), row.sample());
    if let Err(refused) = &admitted {
        let place = refused.diagnostic().and_then(|diagnostic| diagnostic.locator_in_test());
        assert_eq!(place, Some("telemetry.export.cached_sample_matches"));
    }
    admitted.is_ok()
}

#[test]
fn a_measured_statement_belongs_to_the_plain_read_that_measured_it() {
    let grants = grants_of_one_statement();
    let read = capture(CacheRead::StatementGrants.dataset(), CacheRead::StatementGrants);
    assert!(admits(&read, &grants, MeasurementScope::Database));
    assert!(!admits(&read, &grants, MeasurementScope::Server), "a row about the whole server");

    let scoped = Read { bare: false, ..read.clone() };
    assert!(!admits(&scoped, &grants, MeasurementScope::Database), "a read that recorded more about itself");
    let nowhere = Read { partition: SourcePartition::Target, ..read.clone() };
    assert!(!admits(&nowhere, &grants, MeasurementScope::Database), "nobody knows which server had the cache");
    let renamed = Read { source: "another-read".into(), ..read };
    assert!(!admits(&renamed, &grants, MeasurementScope::Database));
    for other in [CacheRead::Runtime.dataset(), CacheRead::Definitions.dataset(), DatasetFields::Operational] {
        assert!(!admits(&capture(other, CacheRead::StatementGrants), &grants, MeasurementScope::Database), "{other:?}");
    }
}

#[test]
fn a_read_of_the_cache_holds_no_other_row() {
    let other = Own::ReadableSecondaryRecoveryScope;
    for read in [CacheRead::StatementGrants, CacheRead::Runtime, CacheRead::Definitions, CacheRead::RetainedPlans] {
        assert!(!admits(&capture(read.dataset(), read), &other, MeasurementScope::Database), "{read:?}");
    }
    let elsewhere = capture(DatasetFields::Operational, CacheRead::StatementGrants);
    assert!(admits(&elsewhere, &other, MeasurementScope::Database), "this rule is only about the cache");
}
