//! Memory clerks of a live server, and the refusal for a login without permission.
use crate::{read::ReadSession, test_support::OwnedSourceFixture};
use culprit_model::{ErrorCode, MeasurementScope};
use culprit_mssql_knowledge::resources::reads::memory_clerks::{MAX_CLERK_GROUPS, read};
use culprit_protocol::CollectionBudget;

#[tokio::test]
#[ignore = "requires the owned loopback SQL Server provider fixture"]
async fn live_native_memory_clerk_groups_preserve_scope_and_permission_failures() {
    let fixture = OwnedSourceFixture::open("culprit").await.unwrap();
    let mut reader = ReadSession::new(fixture.pool.clone(), CollectionBudget::default());
    let result = read(&mut reader, MAX_CLERK_GROUPS).await;
    let clerks = reader.finish(result).await.unwrap();
    let samples = clerks.largest;
    assert_eq!(samples.len() as u64, clerks.all, "a small server shows all of them");
    assert!(!samples.is_empty());
    assert!(samples.iter().any(|sample| sample.identity.id == "MEMORYCLERK_SQLBUFFERPOOL"));
    assert!(samples.iter().all(|sample| sample.is_valid() && sample.scope == MeasurementScope::Server));
    assert!(samples.iter().all(|sample| {
        sample
            .counters
            .iter()
            .find(|counter| counter.key == "clerk_count")
            .and_then(|counter| counter.value.integer())
            .is_some_and(|count| count > 0)
    }));
    let mut reader = ReadSession::new(fixture.limited_pool("culprit"), CollectionBudget::default());
    let result = read(&mut reader, MAX_CLERK_GROUPS).await;
    assert_eq!(reader.finish(result).await.unwrap_err().code, ErrorCode::PermissionDenied);
}
