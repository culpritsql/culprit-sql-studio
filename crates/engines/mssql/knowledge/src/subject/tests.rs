use super::{DatabaseAuthority, Identity};
use crate::activity::reads::held::database_context::fixture::row;
use crate::database_identity::GovernanceProjection;
use crate::instance::fixture::metadata;
use crate::local_source::{self, fixture::azure_platform};
use crate::row::{NativeRow, Val};
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::ErrorCode;

#[tokio::test]
async fn a_server_that_refuses_its_start_time_lacks_a_right_and_is_no_other_platform() {
    let mut reader = FakeRead::new(vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(3))])]),
        Ok(vec![metadata()]),
        Err(refusal(ErrorCode::PermissionDenied, 300)),
        Ok(vec![row(3)]),
    ]);
    let read =
        DatabaseAuthority::LocalDatabase.read(&mut reader, "fixture.invalid", 1433, GovernanceProjection::Identity);
    assert_eq!(read.await.err().unwrap().code, ErrorCode::PermissionDenied);
    assert_eq!(reader.calls.len(), 4);
}

/// Whoever proves itself only before the last row says nothing about that row.
#[tokio::test]
async fn a_server_confirms_only_what_was_read_before_it_answered_again() {
    let mut reader = FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![row(5)])]).with_generation(1);
    let owner = local_source::Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    let answered_at = owner.activity.at.clone();
    let owner = Identity::DatabaseOnServer(Box::new(owner));
    assert!(owner.confirmed_by(&owner, &answered_at));
    assert!(!owner.confirmed_by(&owner, "2100-01-01T00:00:00Z"));
}
