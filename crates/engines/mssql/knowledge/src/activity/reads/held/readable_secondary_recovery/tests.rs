use super::super::current_request_work_fixture::Io;
use super::super::readable_secondary_recovery_fixture::replies;
use super::super::*;
use crate::activity::reads::held::{IdentityDetail, ReadOptions};
use crate::instance::fixture::{epoch, metadata};
use crate::local_source::Context;
use crate::replication::recovery::RecoveryRead;
use crate::row::{NativeRow, Val, lacks, replace};
use crate::session::{ReadError, ReadResult};
use culprit_model::{ActivityKey, NativeActivityIdentity};
use culprit_protocol::request_work::{NativeRequestOrigin, RequestOrigin};
use culprit_protocol::{CollectionBudget, LocalResourceReadScope, NativeReadContext, SourceShutdown};
use std::sync::atomic::Ordering;

async fn native_origin_and_scope() -> (NativeRequestOrigin, LocalResourceReadScope) {
    let mut reader = crate::activity::reads::held::current_request_work_fixture::io(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![crate::activity::reads::held::current_request_work_fixture::authority(
            "2020-01-01T06:00:00Z",
            Some("READ_ONLY"),
        )]),
    ]);
    let owner = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    let partition = owner.source_partition().unwrap();
    let target: culprit_protocol::CollectionTarget = owner.activity.database.into();
    let context = NativeReadContext {
        target: target.clone(),
        partition: partition.clone(),
        database_writable: Some(false),
        observed_from: "2020-01-01T05:59:59Z".into(),
        observed_until: "2020-01-01T05:59:59Z".into(),
    };
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T04:00:00.0030000".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "2020-01-01T05:59:00.0030000".into() }),
        transaction: None,
    };
    let statement_identity = crate::activity::reads::held::RequestLocator::from_native("AABB".into(), 0, -1, 7)
        .unwrap()
        .statement()
        .unwrap();
    let origin = RequestOrigin {
        target: &target,
        partition: &partition,
        database_writable: Some(false),
        observed_at: "2020-01-01T05:59:59Z",
        actor: &actor,
        statement_identity: Some(&statement_identity),
        code: None,
    }
    .into_owned();
    let scope = LocalResourceReadScope::from_context(&context).unwrap();
    (origin, scope)
}

async fn capture(
    replies: Vec<ReadResult<Vec<NativeRow>>>,
) -> (Result<RecoveryRead>, NativeRequestOrigin, ActivityReader<Io>) {
    let (origin, scope) = native_origin_and_scope().await;
    let mut reader = ActivityReader::new(
        crate::activity::reads::held::current_request_work_fixture::io(replies),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    let result = reader.read_readable_secondary_recovery(origin.as_origin(), &scope, None).await;
    (result, origin, reader)
}
#[tokio::test]
async fn actual_local_database_recovery_epoch_and_readonly_ag_redo_bind_the_reader_without_global_incarnation() {
    let (result, origin, mut reader) = capture(replies()).await;
    let read = result.unwrap();
    assert!(read.context.target.database().unwrap().incarnation.is_none());
    let before = read.before.as_ref().unwrap();
    let after = read.after.as_ref().unwrap();
    assert!(before.is_valid() && after.is_valid());
    assert_eq!(before.requests.len(), 1);
    assert_eq!(after.requests.len(), 1);
    let session = &origin.as_origin().actor.session;
    assert!(before.requests[0].reader_is_native_blocker(session));
    assert!(after.requests[0].reader_is_native_blocker(session));
    assert_eq!(before.requests[0].reader_session.as_ref(), Some(session));
    assert_eq!(reader.query_count(), 14);
    {
        let calls = reader.session().trace.calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|sql| sql.contains("drs.is_local=1")).count(), 2);
        assert_eq!(calls.iter().filter(|sql| sql.contains("native.command IN")).count(), 2);
        assert!(
            calls
                .iter()
                .filter(|sql| sql.contains("native.command IN"))
                .all(|sql| sql.contains("native.database_id=DB_ID()") && sql.contains("s.is_user_process=0"))
        );
    }
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
/// The view holds the wait as a 32-bit number of milliseconds, which ends after 25 days.
#[tokio::test]
async fn a_replay_whose_wait_can_not_be_right_still_names_the_reader_that_blocks_it() {
    let mut scripted = replies();
    let rows = scripted[6].as_mut().unwrap();
    rows[0] = replace(&rows[0], &[("redo_wait_ms", Val::Int(-1))]);
    let (result, origin, reader) = capture(scripted).await;
    let read = result.unwrap();
    let (before, after) = (read.before.unwrap(), read.after.unwrap());
    let session = &origin.as_origin().actor.session;
    assert!(
        before.requests[0].reader_is_native_blocker(session) && after.requests[0].reader_is_native_blocker(session)
    );
    assert_eq!((before.requests[0].wait_ms.as_ref(), after.requests[0].wait_ms.is_some()), (None, true));
    assert_eq!(reader.unread_of_record(), [lacks("redo_wait_ms", 1)]);
}
#[tokio::test]
async fn native_error_or_cancel_at_each_phase_never_reacquires_or_finishes_an_uncertain_original() {
    for index in 0..14 {
        let mut scripted = replies();
        scripted[index] = Err(ReadError::Stopped(CollectionStop::Cancelled));
        let (result, _, mut reader) = capture(scripted).await;
        assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::Cancelled, "{index}");
        assert_eq!(reader.query_count(), index as u32 + 1);
        assert_eq!(reader.session().trace.reads_requiring_replacement.load(Ordering::SeqCst), 0);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn foreign_ag_member_reader_generation_and_final_role_do_not_become_native_blockers() {
    for defect in ["reader-reuse", "redo-reuse", "different-wait", "ag-member", "final-role"] {
        let mut scripted = replies();
        let index = if defect == "ag-member" {
            8
        } else if defect == "final-role" {
            13
        } else {
            9
        };
        let rows = scripted[index].as_mut().unwrap();
        let (name, value) = match defect {
            "reader-reuse" => ("reader_generation", Val::Text("2020-01-01T05:00:00.0030000".into())),
            "redo-reuse" => ("redo_generation", Val::Text("2020-01-01T05:00:00.0030000".into())),
            "different-wait" => ("redo_wait_type", Val::Text("PAGEIOLATCH_SH".into())),
            "ag-member" => ("replica_id", Val::Text("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE".into())),
            _ => ("updateability", Val::Text("READ_WRITE".into())),
        };
        rows[0] = replace(&rows[0], &[(name, value)]);
        let (result, origin, mut reader) = capture(scripted).await;
        match defect {
            "ag-member" | "final-role" => assert!(result.is_err(), "{defect}"),
            "redo-reuse" => {
                let read = result.unwrap();
                assert_ne!(
                    read.before.as_ref().unwrap().requests[0].session_generation_without_offset,
                    read.after.as_ref().unwrap().requests[0].session_generation_without_offset
                );
            }
            _ => {
                let read = result.unwrap();
                assert!(
                    !read.after.as_ref().unwrap().requests[0]
                        .reader_is_native_blocker(&origin.as_origin().actor.session)
                );
            }
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
