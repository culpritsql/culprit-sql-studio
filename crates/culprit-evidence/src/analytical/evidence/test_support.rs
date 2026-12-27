//! A committed, portable capture with the same physical rows and recovery object that delivery produces.
use crate::{
    analytical::{
        catalog::PhysicalCatalog,
        test_support::{FixtureDomain, FixtureRecovery, JsonProjection},
    },
    delivery::recovery::{CommittedRange, reopen},
};

pub(super) fn captured(sequence: u32, rows: u32) -> FixtureRecovery {
    let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
    FixtureRecovery::with_rows("file:warehouse", &catalog, sequence, rows).unwrap()
}

pub(super) async fn committed(store: &FixtureRecovery) -> CommittedRange<FixtureDomain> {
    reopen(store, &store.manifest.range_id).await.unwrap()
}
