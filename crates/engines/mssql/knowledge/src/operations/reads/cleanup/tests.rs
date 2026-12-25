use super::require_cleanup_owner;
use crate::activity::reads::held::database_context::fixture::row;
use crate::instance::fixture::{epoch, metadata};
use crate::local_source::Context;
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::ErrorCode;

#[tokio::test]
async fn cleanup_on_a_server_that_refuses_its_start_time_lacks_a_right() {
    let refused = Err(refusal(ErrorCode::PermissionDenied, 300));
    for (started, expected) in [(Ok(vec![epoch(100)]), None), (refused, Some(ErrorCode::PermissionDenied))] {
        let mut reader = FakeRead::new(vec![Ok(vec![metadata()]), started, Ok(vec![row(3)])]);
        let context = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        assert_eq!(require_cleanup_owner(&context).err().map(|error| error.code), expected);
    }
}
