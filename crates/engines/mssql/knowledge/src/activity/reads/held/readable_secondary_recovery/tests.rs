use super::super::current_request_work_fixture::Io;
use super::super::readable_secondary_recovery_fixture::replies;
use super::super::*;
use crate::activity::reads::{
    census_scope::CensusScope,
    held::{IdentityDetail, ReadOptions},
};
use crate::instance::fixture::{epoch, metadata};
use crate::local_source::Context;
use crate::replication::recovery::{RecoveryAnswer, RecoveryRead};
use crate::row::{NativeRow, Val, lacks, replace};
use crate::session::{ReadError, ReadResult};
use culprit_model::{ActivityKey, NativeActivityIdentity};
use culprit_protocol::request_work::{NativeRequestOrigin, RequestOrigin};
use culprit_protocol::source_read::{ReadAuthority, SameAs, SourceReadExecutionScope};
use culprit_protocol::{
    CollectionBudget, CollectionTarget, LocalResourceReadScope, NativeReadContext, SourcePartition, SourceShutdown,
};
use std::sync::atomic::Ordering;

async fn owner() -> Context {
    let mut reader = crate::activity::reads::held::current_request_work_fixture::io(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![crate::activity::reads::held::current_request_work_fixture::authority(
            "2020-01-01T06:00:00Z",
            Some("READ_ONLY"),
        )]),
    ]);
    Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap()
}

async fn native_origin_and_scope() -> (NativeRequestOrigin, SourceReadExecutionScope) {
    let owner = owner().await;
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
    (origin, scope.into())
}

async fn capture(
    replies: Vec<ReadResult<Vec<NativeRow>>>,
) -> (Result<RecoveryRead>, NativeRequestOrigin, ActivityReader<Io>) {
    capture_for(native_origin_and_scope().await, replies).await
}

async fn capture_for(
    question: (NativeRequestOrigin, SourceReadExecutionScope),
    replies: Vec<ReadResult<Vec<NativeRow>>>,
) -> (Result<RecoveryRead>, NativeRequestOrigin, ActivityReader<Io>) {
    let (answer, origin, reader) = answer_for(question, replies).await;
    let of_a_secondary = |answer| match answer {
        RecoveryAnswer::Secondary(read) => *read,
        RecoveryAnswer::NoSecondary { context, .. } => panic!("a secondary: {context:?}"),
    };
    (answer.map(of_a_secondary), origin, reader)
}

async fn answer_for(
    (origin, scope): (NativeRequestOrigin, SourceReadExecutionScope),
    replies: Vec<ReadResult<Vec<NativeRow>>>,
) -> (Result<RecoveryAnswer>, NativeRequestOrigin, ActivityReader<Io>) {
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
                .all(|sql| sql.contains("native.database_id=selected.database_id")
                    && sql.contains("s.is_user_process=0"))
        );
    }
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
/// Somebody approved a question about one run of the server. If the approval or the question is about another run, nobody
/// looks for the request.
#[tokio::test]
async fn a_question_and_its_approval_are_both_about_the_run_that_answers() {
    let (origin, scope) = native_origin_and_scope().await;
    let asked = origin.as_origin();
    let SourcePartition::InstanceLocal { member, .. } = asked.partition else { panic!("a server of its own") };
    let another = SourcePartition::InstanceLocal { member: member.clone(), epoch: Some("another start".into()) };
    let of_another_run = RequestOrigin { partition: &another, ..asked }.into_owned();
    let elsewhere = LocalResourceReadScope::from_context(&NativeReadContext {
        target: asked.target.clone(),
        partition: another.clone(),
        database_writable: Some(false),
        observed_from: asked.observed_at.into(),
        observed_until: asked.observed_at.into(),
    });
    for question in [(of_another_run, scope), (origin.clone(), elsewhere.unwrap().into())] {
        let (read, _, reader) = capture_for(question, replies()).await;
        assert_eq!(CollectionStop::from_error(&read.err().unwrap()), CollectionStop::SourceChanged);
        assert_eq!(reader.query_count(), 3, "only who the server is");
    }
}

/// The poll saw the whole server, so the connection is in a database that takes writes, and the request reads in another
/// one. Whether that one is a secondary is only in the rows about it.
#[tokio::test]
async fn the_redo_is_looked_at_in_the_database_of_a_request_anywhere_on_a_server() {
    let owner = owner().await;
    let SourcePartition::InstanceLocal { member: Some(server), .. } = owner.source_partition().unwrap() else {
        panic!("a server of its own")
    };
    let of_the_server = CensusScope::Instance(Box::new(server.clone())).native_context(&owner, &owner).unwrap();
    let (of_a_database, _) = native_origin_and_scope().await;
    let target = CollectionTarget::Shared(server);
    let origin = RequestOrigin {
        target: &target,
        partition: &of_the_server.partition,
        database_writable: None,
        ..of_a_database.as_origin()
    }
    .into_owned();
    let scope = SourceReadExecutionScope::at(ReadAuthority::ReadableSecondary, SameAs::Run, &of_the_server).unwrap();
    let writes = ("updateability", Val::Text("READ_WRITE".into()));
    let from_elsewhere = || {
        let mut scripted = replies();
        for frame in [2, 13] {
            let rows = scripted[frame].as_mut().unwrap();
            rows[0] = replace(&rows[0], &[("database_id", Val::Int(1)), writes.clone()]);
        }
        for look in [3, 10] {
            let rows = scripted[look].as_mut().unwrap();
            rows[0] = replace(&rows[0], std::slice::from_ref(&writes));
        }
        scripted
    };
    let (read, _, _) = capture_for((origin.clone(), scope.clone()), from_elsewhere()).await;
    let read = read.unwrap();
    let asked = origin.as_origin();
    assert_eq!((&read.context.target, read.context.database_writable), (asked.target, None));
    let (before, after) = (read.before.unwrap(), read.after.unwrap());
    assert_eq!((before.database_id, after.database_id), (7, 7));
    let session = &asked.actor.session;
    assert!(
        before.requests[0].reader_is_native_blocker(session) && after.requests[0].reader_is_native_blocker(session)
    );
    for look in [6, 9] {
        let mut scripted = from_elsewhere();
        let rows = scripted[look].as_mut().unwrap();
        rows[0] = replace(&rows[0], std::slice::from_ref(&writes));
        let (read, _, _) = capture_for((origin.clone(), scope.clone()), scripted).await;
        assert_eq!(CollectionStop::from_error(&read.err().unwrap()), CollectionStop::SourceChanged, "{look}");
    }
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

/// Somebody set it to read-only, or it's a snapshot or a standby. The server has no availability groups, or only for other
/// databases.
#[tokio::test]
async fn a_database_that_only_can_be_read_and_is_no_secondary_has_no_replay() {
    let standby = |value| vec![NativeRow::of(&[("is_in_standby", value)])];
    let said = [(standby(Val::Bool(true)), Some(true)), (standby(Val::Bool(false)), Some(false)), (vec![], None)];
    for (has_groups, (rows, expected)) in
        [false, true].into_iter().flat_map(|groups| said.clone().map(|one| (groups, one)))
    {
        let mut scripted = replies();
        let last_look = scripted.split_off(11);
        scripted.truncate(4);
        let layout = crate::replication::reads::fixture::layout(Val::Int(i64::from(has_groups)), 1);
        scripted.push(Ok(vec![layout]));
        scripted.extend(has_groups.then(|| Ok(vec![])));
        scripted.push(Ok(rows));
        scripted.extend(last_look);
        let asked = scripted.len();
        let (answer, origin, mut reader) = answer_for(native_origin_and_scope().await, scripted).await;
        let RecoveryAnswer::NoSecondary { context, is_standby } = answer.unwrap() else { panic!("no secondary") };
        assert_eq!(is_standby, expected);
        assert_eq!((&context.target, context.database_writable), (origin.as_origin().target, Some(false)));
        assert_eq!(reader.query_count() as usize, asked, "nobody asks for the redo of a database without a replica");
        assert!(reader.unread_of_record().is_empty() && reader.hidden.is_none());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    let mut leaves_its_group = replies();
    leaves_its_group[8] = Ok(vec![]);
    let (read, _, _) = capture(leaves_its_group).await;
    assert_eq!(CollectionStop::from_error(&read.err().unwrap()), CollectionStop::SourceChanged);
}

/// Each database of a secondary has its own replay.
#[tokio::test]
async fn the_replay_of_another_database_is_no_answer() {
    let mut scripted = replies();
    let rows = scripted[6].as_mut().unwrap();
    rows[0] = replace(&rows[0], &[("selected_database_id", Val::Int(8))]);
    let (read, _, _) = capture(scripted).await;
    assert_eq!(CollectionStop::from_error(&read.err().unwrap()), CollectionStop::SourceChanged);
}
