use super::DatabaseAuthority;
use crate::activity::reads::held::database_context::fixture::row;
use crate::database_identity::GovernanceProjection;
use crate::instance::fixture::metadata;
use crate::row::{NativeRow, Val};
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::ErrorCode;

#[tokio::test]
async fn a_server_that_refuses_its_start_time_lacks_a_right_and_is_no_other_platform() {
    for authority in [DatabaseAuthority::LocalDatabase, DatabaseAuthority::LocalFiles] {
        let mut reader = FakeRead::new(vec![
            Ok(vec![NativeRow::of(&[("edition", Val::Int(3))])]),
            Ok(vec![metadata()]),
            Err(refusal(ErrorCode::PermissionDenied, 300)),
            Ok(vec![row(3)]),
        ]);
        let read = authority.read(&mut reader, "fixture.invalid", 1433, GovernanceProjection::Identity).await;
        assert_eq!(read.err().unwrap().code, ErrorCode::PermissionDenied);
        assert_eq!(reader.calls.len(), 4);
    }
}
