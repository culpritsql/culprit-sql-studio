use super::super::activity::tests::{connector, context, epoch, original_actor_on, visibility};
use super::*;
use crate::{native::activity::test_support as actor, read::test_support::Read};
#[cfg(test)]
use culprit_protocol::CollectionReadFields;
use culprit_protocol::{LocalResourceReadScope, activity::ActivityFrame};
#[cfg(test)]
use culprit_read::FrozenStream;

type Original = ActivityFrame<MysqlActivityPoint>;

pub(super) struct Fixture {
    pub(super) original: Box<Original>,
    pub(super) detail: Detail,
    pub(super) budget: CollectionBudget,
}

impl Fixture {
    fn selection(&self) -> BlockingRequest {
        let frame = &self.original;
        let actor = &frame.rows[0];
        let context = &frame.context;
        BlockingRequest::from_origin(
            culprit_mysql_knowledge::activity::SOURCE,
            RequestOrigin {
                target: &context.target,
                partition: &context.partition,
                database_writable: context.database_writable,
                observed_at: &frame.snapshot.at,
                actor: &actor.key,
                statement_identity: actor.statement_identity.as_ref(),
                code: None,
            },
            matches!(self.detail, Detail::MetadataLocks)
                .then(|| LocalResourceReadScope::from_context(context).unwrap()),
        )
        .unwrap()
    }
}

pub(super) fn waiter(at: &str, payload: bool) -> Rec {
    let row = actor::row_with(
        1,
        "Query",
        true,
        &[("state", "Waiting for table metadata lock".into()), ("seconds", 40u64.into()), ("observed_at", at.into())],
    );
    if payload {
        row.with_fields(&[
            ("info", Value::Null),
            ("sql_text", "SELECT id FROM shop.items WHERE id=42".into()),
            ("sql_text_bytes", Value::UInt(37)),
        ])
    } else {
        row
    }
}
pub(super) fn holder(at: &str, thread: u64) -> Rec {
    actor::row_with(2, "Sleep", false, &[("thread_id", thread.into()), ("observed_at", at.into())])
}
#[cfg(test)]
async fn request() -> Fixture {
    request_on("8.4.6").await
}
pub(super) fn member(version: &str) -> &'static str {
    if version.contains("MariaDB") { "q83hHHfky00d9QAi5bwmy+JVlfE=" } else { "f54a461c-0001-4000-8000-000000000001" }
}
pub(super) async fn request_on(version: &str) -> Fixture {
    Fixture {
        original: original_actor_on(waiter("2020-01-01T06:00:00.100000Z", false), version, member(version)).await,
        detail: Detail::Blocking,
        budget: bounded_budget(&CollectionBudget::default()),
    }
}
fn metadata_edge() -> Rec {
    Rec::from_values(vec![
        ("session", 1u64.into()),
        ("blocking", 2u64.into()),
        ("mode", "EXCLUSIVE".into()),
        ("resource", "METADATA".into()),
        ("object", "shop.items".into()),
        ("index_name", Value::Null),
        ("native_lock_id", Value::Null),
        ("native_engine", Value::Null),
        ("requesting_native_thread", 101u64.into()),
        ("blocking_native_thread", 102u64.into()),
    ])
}
pub(super) fn reader(request: &Fixture) -> Reader<Read> {
    Reader {
        io: Read::with(vec![
            context("2020-01-01T06:00:01Z", 1),
            epoch(),
            visibility(),
            Ok(actor::consumers(true)),
            Ok(vec![Rec::from_values(vec![("enabled", "YES".into())])]),
            Ok(vec![waiter("2020-01-01T06:00:01.100000Z", true)]),
            Ok(vec![]),
            Ok(vec![metadata_edge()]),
            Ok(vec![waiter("2020-01-01T06:00:01.200000Z", false), holder("2020-01-01T06:00:01.200000Z", 102)]),
            Ok(vec![]),
            Ok(vec![metadata_edge()]),
            Ok(vec![waiter("2020-01-01T06:00:01.300000Z", false), holder("2020-01-01T06:00:01.300000Z", 102)]),
            context("2020-01-01T06:00:01.400000Z", 1),
            epoch(),
            visibility(),
        ])
        .with_native_phases()
        .with_query_budget(33, 7),
        connector: connector(),
        focus: request.selection(),
        budget: request.budget.clone(),
        verified: None,
        generation: None,
    }
}
pub(super) async fn observe_blocking(reader: &mut Reader<Read>) -> Result<Box<BlockingCapture>> {
    let FrozenCapture::Blocking(frame) = reader.observe().await? else { panic!("native blocking capture") };
    Ok(frame)
}
#[cfg(test)]
#[tokio::test]
async fn selected_native_metadata_owner_survives_both_points_eof_and_all_thirty_three_owned_phases() {
    for version in ["8.4.6", "11.8.9-MariaDB-ubu2404"] {
        let request = request_on(version).await;
        let mut reader = reader(&request);
        for index in [0, 12] {
            let row = reader.io.replies[index].as_mut().unwrap().remove(0);
            reader.io.replies[index] = Ok(vec![row.with_fields(&[("version", version.into())])]);
        }
        for index in [2, 14] {
            let row = reader.io.replies[index].as_mut().unwrap().remove(0);
            reader.io.replies[index] = Ok(vec![row.with_fields(&[("native_member", member(version).into())])]);
        }
        let capture = observe_blocking(&mut reader).await.unwrap();
        assert_eq!(reader.query_count(), 33);
        assert!(request.selection().origin().matches_scope(&capture.frame.context));
        assert_eq!(capture.outcome.binding, FocusedRequestBinding::Matched);
        assert_eq!(capture.outcome.membership, FocusedRequestMembership::Observed);
        assert_eq!(capture.request_end, BlockingRequestState::SameStatement);
        assert_eq!(capture.closure.status, BlockingClosureStatus::Observed);
        assert_eq!(capture.closure.max_participants, request.budget.max_snapshot_rows);
        assert_eq!(capture.frame.snapshot.coverage.source, culprit_mysql_knowledge::blocking_capture::SOURCE);
        assert_eq!(capture.frame.snapshot.native_rows, 2);
        assert!(!capture.frame.snapshot.coverage.complete_scope);
        assert_eq!(capture.frame.rows.len(), 2);
        let holder = capture.frame.rows.iter().find(|row| row.key.session.id == "2").unwrap();
        assert!(holder.idle);
        assert!(!holder.statement.is_available());
        let keys = capture.frame.rows.into_iter().map(|row| row.key).collect();
        let mut buffer = FrozenStream::new(keys);
        assert!(matches!(
            buffer.page(None, &request.budget).unwrap(),
            CollectionReadFields::Page { records, next_cursor: None } if records.len() == 2
        ));
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), 33, "paging and verification cannot dispatch another native phase");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn caller_thirty_two_cannot_publish_a_frame_without_the_mandatory_final_native_guard() {
    let mut request = request().await;
    request.budget.max_queries = 32;
    let mut reader = reader(&request);
    reader.io = reader.io.with_query_budget(32, 7);
    let error = reader.observe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert!(reader.verified.is_none());
    assert_eq!(reader.query_count(), 32);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[cfg(test)]
#[tokio::test]
async fn ended_reused_or_changed_requests_cannot_donate_later_lock_edges_or_sql_to_the_original() {
    for defect in ["root-ended", "root-reused", "holder-reused", "edge-foreign", "edges-empty"] {
        let request = request().await;
        let mut reader = reader(&request);
        match defect {
            "root-ended" => reader.io.replies[11] = Ok(vec![holder("2020-01-01T06:00:01.300000Z", 102)]),
            "root-reused" => {
                reader.io.replies[11] = Ok(vec![
                    waiter("2020-01-01T06:00:01.300000Z", false).with_fields(&[("event_id", 4u64.into())]),
                    holder("2020-01-01T06:00:01.300000Z", 102),
                ])
            }
            "holder-reused" => {
                reader.io.replies[11] =
                    Ok(vec![waiter("2020-01-01T06:00:01.300000Z", false), holder("2020-01-01T06:00:01.300000Z", 999)])
            }
            "edge-foreign" => {
                reader.io.replies[10] =
                    Ok(vec![metadata_edge().with_fields(&[("blocking_native_thread", 999u64.into())])])
            }
            _ => {
                reader.io.replies[7] = Ok(vec![]);
                reader.io.replies[10] = Ok(vec![]);
                reader.io.replies[8] = Ok(vec![waiter("2020-01-01T06:00:01.200000Z", false)]);
                reader.io.replies[11] = Ok(vec![waiter("2020-01-01T06:00:01.300000Z", false)]);
            }
        }
        let observed = observe_blocking(&mut reader).await.unwrap();
        assert!(observed.closure.status.is_limited(), "{defect}");
        assert_eq!(observed.frame.rows.len(), 1, "{defect} must not name a different current holder or query");
        assert_eq!(reader.query_count(), 33);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn original_member_epoch_role_and_held_transport_remain_mandatory_before_publication() {
    for defect in ["member", "role", "server", "transport", "unknown-transport"] {
        let request = request().await;
        let mut reader = reader(&request);
        match defect {
            "member" => {
                reader.io.replies[14] = Ok(vec![
                    visibility()
                        .unwrap()
                        .remove(0)
                        .with_fields(&[("native_member", "f54a461c-0001-4000-8000-000000000002".into())]),
                ])
            }
            "role" => {
                reader.io.replies[12] = Ok(vec![
                    context("2020-01-01T06:00:01.400000Z", 1)
                        .unwrap()
                        .remove(0)
                        .with_fields(&[("read_only", 1u64.into())]),
                ])
            }
            "server" => reader.io.replies[12] = context("2020-01-01T06:00:01.400000Z", 2),
            "transport" => reader.io.change_generation_after = Some(8),
            _ => reader.io.generation = None,
        }
        assert!(reader.observe().await.is_err(), "{defect}");
        assert!(reader.verified.is_none());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn native_errors_at_every_selected_phase_stop_once_preserve_first_cause_and_close_the_same_owner() {
    for index in 0..15 {
        for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
            let request = request().await;
            let mut reader = reader(&request);
            reader.io.replies[index] = Err(stop.error());
            reader.io.change_generation_after = Some(index + 1);
            reader.io.shutdown = Some(SourceShutdown::Unconfirmed);
            let error = reader.observe().await.err().unwrap();
            assert_eq!(CollectionStop::from_error(&error), stop, "phase{index}");
            assert_eq!(reader.io.queries.len(), index + 1);
            assert!(reader.verified.is_none());
            let paid = reader.query_count();
            assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
            assert_eq!(reader.io.closed, 1);
            assert_eq!(reader.query_count(), paid);
        }
    }
}
#[cfg(test)]
#[tokio::test]
async fn construction_and_close_do_no_native_work_and_stricter_declared_caps_stay_stricter() {
    let request = request().await;
    let mut source = native_source(connector(), request.selection(), &request.budget);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 0);
    let tight = CollectionBudget {
        max_queries: 12,
        max_snapshot_rows: 1,
        page_rows: 1,
        statement_timeout_ms: 50,
        total_timeout_ms: 100,
        total_bytes: 8192,
        page_bytes: 2048,
        max_sql_bytes: 512,
        ..CollectionBudget::default()
    };
    assert_eq!(bounded_budget(&tight), tight);
}

#[cfg(test)]
#[tokio::test]
async fn source_owned_admission_binds_compiled_profile_and_refuses_a_foreign_epoch_before_population() {
    use crate::{native_profile::NativeProfile, read::test_support::Approval};
    use culprit_read::NativeProfileGuard;
    use std::sync::atomic::{AtomicBool, Ordering};
    let request = request().await;
    let active = Arc::new(AtomicBool::new(true));
    let context = &request.original.context;
    let exact = LocalResourceReadScope::from_context(context).unwrap();
    let mut foreign = exact.clone();
    let culprit_protocol::SourcePartition::InstanceLocal { epoch, .. } = &mut foreign.partition else {
        panic!("native scope")
    };
    *epoch = Some("foreign-native-process".into());
    assert!(foreign.is_valid());
    for (scope, admitted) in [(exact, true), (foreign, false)] {
        let mut native = reader(&request);
        let guard = NativeProfileGuard::new(Arc::new(Approval {
            active: active.clone(),
            allows_context: move |context: &NativeReadContext| scope.matches_context(context),
        }));
        native.connector = Arc::new(native.connector.with_profile(NativeProfile::builtin(guard, || Ok(true))));
        if admitted {
            let capture = observe_blocking(&mut native).await.unwrap();
            assert_eq!(capture.frame.rows.len(), 2);
            assert!(native.verify().await.unwrap());
            assert_eq!(native.query_count(), 33);
        } else {
            assert_eq!(
                CollectionStop::from_error(&native.observe().await.err().unwrap()),
                CollectionStop::SourceChanged
            );
            assert_eq!(native.query_count(), 12, "native admission precedes any population query");
            assert!(native.verified.is_none());
        }
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
    active.store(false, Ordering::Release);
    let guard = NativeProfileGuard::new(Arc::new(Approval {
        active,
        allows_context: |_: &NativeReadContext| panic!("retired authority must not reach native verification"),
    }));
    let mut native = reader(&request);
    native.connector = Arc::new(native.connector.with_profile(NativeProfile::builtin(guard, || Ok(true))));
    assert!(native.observe().await.is_err());
    assert_eq!(native.query_count(), 7, "the only charges are the fixture's already accounted setup");
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

#[cfg(test)]
#[tokio::test]
async fn actual_selected_reader_binds_native_index_keys_and_withholds_owner_sql_bodies() {
    for version in ["8.4.6", "11.8.9-MariaDB-ubu2404"] {
        let request = request_on(version).await;
        let mut native = reader(&request);
        for index in [0, 12] {
            let row = native.io.replies[index].as_mut().unwrap().remove(0);
            native.io.replies[index] = Ok(vec![row.with_fields(&[("version", version.into())])]);
        }
        for index in [2, 14] {
            let row = native.io.replies[index].as_mut().unwrap().remove(0);
            native.io.replies[index] = Ok(vec![row.with_fields(&[("native_member", member(version).into())])]);
        }
        let result = observe_blocking(&mut native).await.unwrap();
        assert_eq!(result.frame.rows.len(), 2);
        assert_eq!(native.io.queries.len(), 15);
        let selected = if version.contains("MariaDB") { Value::UInt(1) } else { Value::UInt(101) };
        for index in [6, 9] {
            assert_eq!(native.io.queries[index].1.as_slice(), std::slice::from_ref(&selected));
        }
        for index in [7, 10] {
            assert_eq!(native.io.queries[index].1, [Value::UInt(101)]);
        }
        for index in [8, 11] {
            assert_eq!(native.io.queries[index].1, [Value::UInt(1), Value::UInt(2)]);
            assert!(!native.io.queries[index].0.contains("AS sql_text"));
            assert!(!native.io.queries[index].0.contains("OCTET_LENGTH"));
        }
        if !version.contains("MariaDB") {
            assert!(native.io.queries[6].0.contains("WHERE w.REQUESTING_THREAD_ID=?"));
        }
        assert!(
            !native.io.queries.iter().any(|(sql, _, _)| sql.contains("sys.schema_table_lock_waits")),
            "selected work cannot materialize an unrelated global TEMPTABLE view"
        );
        assert_eq!(native.query_count(), 33);
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
}

pub(super) async fn metadata_request_on(version: &str) -> Fixture {
    let mut request = request_on(version).await;
    request.detail = Detail::MetadataLocks;
    request.budget = metadata_budget(&CollectionBudget::default());
    request
}

#[cfg(test)]
#[tokio::test]
async fn a_blocking_read_that_the_server_can_not_answer_names_the_right_or_the_setting() {
    use culprit_model::error::SourceRefusal;
    use culprit_mysql_knowledge::{activity::STATEMENT_CONSUMERS, lock_capture::METADATA_INSTRUMENT};
    let field = |row: Result<Vec<Rec>>, name: &'static str| {
        Ok(vec![row.unwrap().remove(0).with_fields(&[(name, Value::UInt(0))])])
    };
    let at = "2020-01-01T06:00:01Z";
    let off = Ok(vec![Rec::from_values(vec![("enabled", "NO".into())])]);
    for (index, reply, reason) in [
        (0, field(context(at, 1), "performance_schema"), SourceRefusal::switched_off("performance_schema")),
        (
            2,
            field(visibility(), "process_wide"),
            SourceRefusal::missing_right(&[culprit_model::error::DeclaredRight::everywhere("PROCESS")]),
        ),
        (3, Ok(actor::consumers(false)), SourceRefusal::switched_off(STATEMENT_CONSUMERS)),
        (4, off, SourceRefusal::switched_off(METADATA_INSTRUMENT)),
    ] {
        let mut reader = reader(&request().await);
        reader.io.replies[index] = reply;
        if index == 0 {
            // With performance_schema off nobody asks when the server started.
            reader.io.replies.remove(1);
        }
        let refused = reader.observe().await.err().unwrap();
        assert_eq!(refused.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref()), Some(&reason));
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceUnavailable, "only this read rests");
        assert!(reader.verified.is_none());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
