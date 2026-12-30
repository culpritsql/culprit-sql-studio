//! A capture of a declared read holds its rows and nothing else, and no other capture holds those.
use super::*;
use crate::{
    dataset::MssqlDataset,
    own_scopes::tests::{Own, Read, member, saved},
    plan_cache::reads::grants,
    plan_capture::cache::CacheRead,
};
use culprit_model::{MeasurementScope, StateSourceCoverage};
use culprit_protocol::{
    DatasetFields, ObservedSourceId,
    own_rows::{StoredRow, test_support::SavedRow},
};

const GRANTS: DeclaredRead = DeclaredRead::StatementGrants;

fn grants_of_one_statement() -> Own {
    let grants = grants::decode(&grants::fixture::row(), &grants::fixture::layout()).unwrap();
    Own::MssqlStatementGrants(Box::new(grants))
}

/// A plain capture of the dataset under the names of the read.
fn capture(dataset: DatasetFields<MssqlDataset>, read: DeclaredRead) -> Read {
    let sources = vec![StateSourceCoverage::observed(read.source().into(), 1, false)];
    Read { bare: true, ..saved(dataset, member(), read.capture(), sources) }
}

fn admits(capture: &Read, own: &Own, scope: MeasurementScope) -> bool {
    let source = ObservedSourceId(GRANTS.source().into());
    let row = SavedRow { source, key: "statement".into(), scope, identity: None };
    may_hold(capture, Some(own), row.sample())
}

#[test]
fn a_measured_statement_belongs_to_the_plain_read_that_measured_it() {
    let grants = grants_of_one_statement();
    let read = capture(GRANTS.dataset(), GRANTS);
    assert!(admits(&read, &grants, MeasurementScope::Database));
    assert!(!admits(&read, &grants, MeasurementScope::Server), "a row about the whole server");

    let scoped = Read { bare: false, ..read.clone() };
    assert!(!admits(&scoped, &grants, MeasurementScope::Database), "a read that recorded more about itself");
    let nowhere = Read { partition: SourcePartition::Target, ..read.clone() };
    assert!(!admits(&nowhere, &grants, MeasurementScope::Database), "nobody knows which server had the cache");
    let renamed = Read { source: "another-read".into(), ..read };
    assert!(!admits(&renamed, &grants, MeasurementScope::Database));
    for other in [DeclaredRead::CachedRuntime.dataset(), CacheRead::Definitions.dataset(), DatasetFields::Operational] {
        assert!(!admits(&capture(other, GRANTS), &grants, MeasurementScope::Database), "{other:?}");
    }
}

#[test]
fn a_capture_of_a_read_holds_no_other_row() {
    let other = Own::ReadableSecondaryRecoveryScope;
    for read in DeclaredRead::ALL {
        assert!(!admits(&capture(read.dataset(), *read), &other, MeasurementScope::Database), "{read:?}");
    }
    for read in [CacheRead::Definitions, CacheRead::RetainedPlans] {
        let sources = vec![StateSourceCoverage::observed(read.source().into(), 1, false)];
        let capture = Read { bare: true, ..saved(read.dataset(), member(), read.name(), sources) };
        assert!(!admits(&capture, &other, MeasurementScope::Database), "{read:?}");
    }
    let elsewhere = capture(DatasetFields::Operational, GRANTS);
    assert!(admits(&elsewhere, &other, MeasurementScope::Database), "no declared read fills this dataset");
}

/// A host that embeds Culprit names its captures itself. That says nothing about the rows of a whole list.
#[test]
fn a_host_can_name_the_capture_of_a_whole_list() {
    let mut free = 0;
    for &read in DeclaredRead::ALL {
        let own = capture(read.dataset(), read);
        let renamed = Read { source: "a-name-of-the-host".into(), ..own.clone() };
        // The other reasons to refuse a capture stay the same under any name.
        if read.needs_its_name() {
            assert!(!read.took(&renamed), "{read:?}");
        } else {
            assert_eq!(read.took(&renamed), read.took(&own), "{read:?}");
            free += usize::from(read.took(&renamed));
        }
    }
    assert!(free > 0, "no read of the table is a whole list");
}
