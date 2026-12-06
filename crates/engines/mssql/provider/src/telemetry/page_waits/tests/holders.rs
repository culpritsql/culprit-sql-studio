use super::*;
use crate::{
    activity::page_targets::holders::test_replies,
    read::ReadError,
    telemetry::page_holders,
    value::{Rec, Val},
};
use culprit_model::{
    Error, ErrorCode,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql_knowledge::request_work::page_waits::{
    PageWaitRelation,
    holders::{HolderLookup, NativeHolderObservation, PageTaskHolderRelation},
    writers::PageWriterTargetState,
};

fn wire_size(observation: &NativeHolderObservation, limit: usize) -> culprit_model::Result<usize> {
    let bytes = format!("{observation:?}").len();
    if bytes > limit { Err(culprit_protocol::CollectionStop::ByteLimit.error()) } else { Ok(bytes) }
}

async fn native_holder_lookup() -> HolderLookup {
    let mut probe_replies = test_replies();
    probe_replies[1] = Ok(vec![probe_replies[1].as_ref().unwrap()[0].clone()]);
    let mut probe = page_population::from_reader(reader(probe_replies), PagePopulation::Database);
    let captured = probe.observe().await.unwrap();
    let _ = probe.close().await;
    let page = &captured.snapshot.observations[0];
    let origin = RequestOrigin {
        target: &captured.context.target,
        partition: &captured.context.partition,
        database_writable: captured.context.database_writable,
        observed_at: &captured.context.observed_until,
        actor: &page.request.key,
        statement_identity: page.request.statement_identity.as_ref().unwrap(),
    }
    .into_owned();
    HolderLookup {
        origin,
        epoch: captured.context.partition.native_epoch().unwrap().to_owned(),
        query_hash: page.request.query_hash.clone(),
        participant_wait_type: page.request.wait.as_ref().and_then(|wait| wait.native_type.clone()),
        key: page.key().unwrap(),
        address: page.observed_address.unwrap(),
        task: page.task_wait.clone().unwrap(),
        target: page.target.clone().unwrap(),
        original_observed_until: page.observed_until.clone(),
    }
}

fn with_verify() -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    let mut replies = test_replies();
    replies.push(Ok(vec![context()]));
    replies
}

#[tokio::test]
async fn holder_factory_is_lazy_and_respects_every_stricter_dimension() {
    let lookup = native_holder_lookup().await;
    let strict = CollectionBudget {
        page_rows: 1,
        max_snapshot_rows: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        max_sql_bytes: 1024,
        max_plan_bytes: 1024,
        max_pages: 1,
        max_queries: 2,
        statement_timeout_ms: 20,
        total_timeout_ms: 40,
    };
    assert_eq!(holder_budget(&strict), strict);
    let source = page_holders::open(
        Arc::new(Pool::new(tiberius::Config::new(), None)),
        lookup,
        &strict,
        wire_size,
        "fixture.invalid".into(),
        1433,
        None,
    )
    .unwrap();
    assert_eq!(source.query_count(), 0);
}

#[tokio::test]
async fn one_partial_aggregate_captures_exact_task_holder_identity_and_is_verified_on_the_same_native_owner() {
    let lookup = native_holder_lookup().await;
    let mut source = page_holders::from_reader(reader(with_verify()), lookup, wire_size);
    let captured = source.observe().await.unwrap();
    assert_eq!(source.query_count(), 15);
    let point = &captured.observation;
    assert_eq!(point.before.holder.relation, PageTaskHolderRelation::QualifiedRequest);
    assert_eq!(point.before.holder.request.as_ref().unwrap().key.session.id, "43");
    assert_eq!(point.page.as_ref().unwrap().request.key.session.id, "42");
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 16);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn optional_sql_permission_and_size_failures_preserve_native_actor_and_distinct_payload_and_coverage_reasons() {
    for oversized in [false, true] {
        let lookup = native_holder_lookup().await;
        let mut replies = with_verify();
        replies[10] = if oversized {
            let row = &replies[10].as_ref().unwrap()[0];
            Ok(vec![replace(row, &[("source_bytes", Val::Int(1_000_000)), ("payload", Val::Null)])])
        } else {
            Err(ReadError::Source(Error::new(ErrorCode::PermissionDenied, "controlled SQL access denial")))
        };
        let mut source = page_holders::from_reader(reader(replies), lookup, wire_size);
        let captured = source.observe().await.unwrap();
        assert_eq!(captured.optional_sql_error, (!oversized).then_some(ErrorCode::PermissionDenied));
        let point = &captured.observation;
        assert_eq!(point.before.wait, PageWaitRelation::OriginalObserved);
        assert_eq!(point.before.holder.relation, PageTaskHolderRelation::QualifiedRequest);
        assert!(matches!(
            &point.before.holder.request.as_ref().unwrap().statement,
            DefinitionPayload::Unavailable { reason }
                if *reason == if oversized { PayloadUnavailable::Oversized } else { PayloadUnavailable::SourceUnavailable }
        ));
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn denied_task_visibility_is_unavailable_not_disappearance_and_performs_no_payload_or_page_work() {
    let lookup = native_holder_lookup().await;
    let replies = test_replies();
    let supplied = &replies[1].as_ref().unwrap()[0];
    let hidden = Rec::of(
        &supplied
            .columns()
            .map(|(name, value)| {
                (
                    name,
                    if name == "task_visibility" {
                        Val::Bool(false)
                    } else if name.starts_with("task_") || name.starts_with("checked_task_") {
                        Val::Null
                    } else {
                        value.clone()
                    },
                )
            })
            .collect::<Vec<_>>(),
    );
    let mut source = page_holders::from_reader(
        reader(vec![
            Ok(vec![context()]),
            Ok(vec![hidden.clone()]),
            Ok(vec![context()]),
            Ok(vec![hidden]),
            Ok(vec![context()]),
            Ok(vec![context()]),
        ]),
        lookup,
        wire_size,
    );
    let captured = source.observe().await.unwrap();
    assert!(captured.task_visibility_unavailable);
    assert_eq!(captured.optional_sql_error, None);
    assert_eq!(source.query_count(), 5);
    let point = &captured.observation;
    assert_eq!(point.target_state, PageWriterTargetState::Unavailable);
    assert!(point.page.is_none());
    assert_eq!(point.before.wait, PageWaitRelation::Unqualified);
    assert_eq!(point.after.wait, PageWaitRelation::Unqualified);
    assert_eq!(point.before.holder.relation, PageTaskHolderRelation::Unavailable);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cancelled_or_unconfirmed_holder_source_never_verifies_after_timeout() {
    let lookup = native_holder_lookup().await;
    let mut native = FakeRead::new(with_verify()).pause_on_query(2);
    native.shutdown = SourceShutdown::Unconfirmed;
    let mut source = page_holders::from_reader(reader_with_native(native), lookup, wire_size);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(5), source.observe()).await.is_err());
    assert_eq!(source.query_count(), 2);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 2);
}
