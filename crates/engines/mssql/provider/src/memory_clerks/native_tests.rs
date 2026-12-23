//! Memory clerks of a live server, and the refusal for a login without permission.
use crate::{
    conn::Pool,
    read::ReadSession,
    test_support::{OwnedSourceFixture, config},
};
use culprit_model::{ErrorCode, MeasurementScope};
use culprit_mssql_knowledge::resources::reads::memory_clerks::{MAX_CLERK_GROUPS, read};
use culprit_protocol::CollectionBudget;
use std::sync::Arc;

#[tokio::test]
#[ignore = "requires the owned loopback SQL Server provider fixture"]
async fn live_native_memory_clerk_groups_preserve_scope_and_permission_failures() {
    let fixture = OwnedSourceFixture::open("culprit").await.unwrap();
    let mut reader = ReadSession::new(fixture.pool.clone(), CollectionBudget::default());
    let result = read(&mut reader, MAX_CLERK_GROUPS).await;
    let samples = reader.finish(result).await.unwrap();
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
    let mut configuration = config(fixture.port, &fixture.database, fixture.password().expose_secret(), "culprit");
    configuration.authentication(tiberius::AuthMethod::sql_server(
        std::env::var("CULPRIT_SMOKE_LIMITED_USER").unwrap(),
        std::env::var("CULPRIT_SMOKE_LIMITED_PASSWORD").unwrap(),
    ));
    let mut reader = ReadSession::new(Arc::new(Pool::new(configuration, None)), CollectionBudget::default());
    let result = read(&mut reader, MAX_CLERK_GROUPS).await;
    assert_eq!(reader.finish(result).await.unwrap_err().code, ErrorCode::PermissionDenied);
}
