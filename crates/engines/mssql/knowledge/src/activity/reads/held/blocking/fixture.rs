use crate::activity::blocking::BlockingLookup;
use crate::activity::reads::held::database_context::fixture::row as authority;
use crate::activity::reads::held::fixture::{details, metadata};
use crate::activity::reads::held::{ActivityReader, IdentityDetail, ReadOptions};
use crate::instance::fixture::{epoch, metadata as platform};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_protocol::activity::ActivityWaitOwner;
use culprit_protocol::request_work::RequestOrigin;
use culprit_protocol::{CollectionBudget, SourceShutdown};

pub fn waiter() -> NativeRow {
    replace(&metadata(42), &[("edition", Val::Int(3)), ("major", Val::Int(16)), ("replica_id", Val::Null)])
}

pub fn owner() -> NativeRow {
    replace(
        &metadata(55),
        &[
            ("edition", Val::Int(3)),
            ("major", Val::Int(16)),
            ("replica_id", Val::Null),
            ("request_id", Val::Null),
            ("request_generation", Val::Null),
            ("state", Val::Text("sleeping".into())),
            ("no_current_request", Val::Int(1)),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
        ],
    )
}

pub fn bound() -> Vec<ReadResult<Vec<NativeRow>>> {
    vec![Ok(vec![platform()]), Ok(vec![epoch(100)]), Ok(vec![replace(&authority(3), &[("replica_id", Val::Null)])])]
}

pub fn replies(rows: Vec<NativeRow>, observed: bool, enrich: bool) -> Vec<ReadResult<Vec<NativeRow>>> {
    let mut result = bound();
    result.push(Ok(if rows.is_empty() { vec![replace(&authority(3), &[("replica_id", Val::Null)])] } else { rows }));
    if enrich {
        result.push(Ok(vec![details(42, "SELECT * FROM dbo.orders WHERE id=42")]));
    }
    if observed {
        result.push(Ok(vec![crate::activity::reads::held::page_targets::fixture::participant(0, &waiter())]));
    }
    result.extend(bound());
    result
}

pub fn reader(replies: Vec<ReadResult<Vec<NativeRow>>>, budget: CollectionBudget) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        FakeRead::new(replies),
        ReadOptions { budget, identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    )
}

pub async fn native_lookup() -> BlockingLookup {
    lookup_of(waiter()).await
}

pub async fn lookup_of(waiter: NativeRow) -> BlockingLookup {
    let mut values = bound();
    values.push(Ok(vec![waiter, owner()]));
    values.extend(bound());
    let mut original = reader(values, CollectionBudget::default());
    let frame = crate::activity::reads::held::census::capture(&mut original, None).await.unwrap();
    assert_eq!(original.close().await, SourceShutdown::Quiescent);
    let current = frame.rows.iter().find(|row| row.key.session.id == "42").unwrap();
    let owners = current.wait.iter().flat_map(|wait| &wait.owners).filter_map(ActivityWaitOwner::session).collect();
    let statement_identity = current.statement_identity.as_ref();
    BlockingLookup {
        origin: RequestOrigin {
            target: &frame.context.target,
            partition: &frame.context.partition,
            database_writable: frame.snapshot.database_writable,
            observed_at: &frame.snapshot.at,
            actor: &current.key,
            statement_identity,
            code: current.code.as_ref().map(|code| &code.identity),
        }
        .into_owned(),
        epoch: frame.snapshot.epoch.clone().unwrap(),
        query_hash: current.query_hash.clone(),
        owner_sessions: owners,
    }
}
