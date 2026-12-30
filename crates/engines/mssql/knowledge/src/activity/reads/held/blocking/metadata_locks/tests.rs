use super::fixture::{CHECK, FIRST_LOCKS, LAST_LOCKS, TEXTS, actors, endpoint, entries, fields, native_lock, replies};
use super::*;
use crate::activity::MssqlActivityPoint;
use crate::activity::locks::{
    MssqlActivityLock, MssqlObjectLockAvailability, MssqlObjectLockMode, MssqlObjectLockPoint,
};
use crate::activity::reads::held::ActivityReader;
use crate::activity::reads::held::blocking::fixture::{SESSIONS, from_server, lookup_from, lookup_of, reader, waiter};
use crate::activity::reads::held::blocking::metadata_locks::data::{NativeEntry, NativeTask};
use crate::activity::reads::held::fixture::without_statement;
use crate::activity::reads::held::page_targets::fixture::participant;
use crate::activity::reads::roster::fixture::position;
use crate::row::{Val, replace};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};

fn object_points<'a>(rows: &'a [MssqlActivityPoint], session: &str) -> Vec<&'a MssqlObjectLockPoint> {
    rows.iter()
        .find(|row| row.key.session.id == session)
        .and_then(|row| row.wait.as_ref())
        .and_then(|wait| wait.resources.as_ref())
        .into_iter()
        .flatten()
        .filter_map(|lock| match lock.native.as_deref() {
            Some(MssqlActivityLock::Object(point)) => Some(point.as_ref()),
            _ => None,
        })
        .collect()
}
fn qualified_cascade(rows: &[MssqlActivityPoint]) -> bool {
    let victim_ok = object_points(rows, "42").iter().any(|point| {
        point.availability == MssqlObjectLockAvailability::Observed
            && point.snapshot_complete
            && point.waiter_matches
            && point.waiter_settled
            && point.blockers.iter().any(|blocker| {
                blocker.context.owner.session().is_some_and(|session| session.id == "55")
                    && blocker.matched
                    && blocker.settled
                    && blocker.waiting_mode == Some(MssqlObjectLockMode::SchemaModification)
                    && blocker.waiting_status.as_deref() == Some("WAIT")
                    && !blocker.native_wait_edges.is_empty()
            })
    });
    let gatekeeper_ok = object_points(rows, "55").iter().any(|point| {
        point.availability == MssqlObjectLockAvailability::Observed
            && point.snapshot_complete
            && point.waiter_matches
            && point.waiter_settled
            && point.requested_mode == Some(MssqlObjectLockMode::SchemaModification)
            && point.requested_status.as_deref() == Some("WAIT")
            && point.blockers.iter().any(|blocker| {
                blocker.context.owner.session().is_some_and(|session| session.id == "66")
                    && blocker.matched
                    && blocker.settled
                    && blocker.granted_modes.contains(&MssqlObjectLockMode::Other("IX".into()))
                    && !blocker.native_wait_edges.is_empty()
            })
    });
    victim_ok && gatekeeper_ok
}

#[tokio::test]
async fn selected_schema_wait_pays_two_same_reader_snapshots_and_proves_the_full_native_queue_with_an_idle_holder() {
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let mut current = reader(replies(endpoint(entries()), endpoint(entries())), CollectionBudget::default());
    let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert!(qualified_cascade(&observed.frame.rows));
    let gatekeeper = object_points(&observed.frame.rows, "55")[0];
    assert_eq!(gatekeeper.requested_mode, Some(MssqlObjectLockMode::SchemaModification));
    assert_eq!(gatekeeper.blockers[0].granted_modes, [MssqlObjectLockMode::Other("IX".into())]);
    assert_eq!(current.query_count(), 13);
    let calls = &current.session().calls;
    // A census has two dispatches and one scripted reply.
    assert!(calls[TEXTS + 1].sql.contains("@text"), "SQL comes after the graph proof and before lock details");
    assert_eq!(calls[FIRST_LOCKS + 1].sql, sql::query());
    assert_eq!(calls[LAST_LOCKS + 1].sql, sql::settled());
    assert_eq!(calls[FIRST_LOCKS + 1].limit, 4);
    let [SqlParameter::Text(cohort), SqlParameter::Integer(limit)] = calls[FIRST_LOCKS + 1].parameters.as_slice()
    else {
        panic!()
    };
    assert!(cohort.contains("session=\"66\"") && cohort.contains("request=\"-1\""));
    let object = "<object database=\"7\" id=\"245575913\"/></activity>";
    assert!(
        cohort.ends_with(object) && cohort.matches("<object ").count() == 1,
        "both wait for the same one: {cohort}"
    );
    assert!(*limit > 0 && *limit <= 512);
    assert!(observed.frame.context.target.database().unwrap().incarnation.is_none());
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    assert_eq!(current.session().closed, 1);
}

/// It lists only the locks on what the sessions waited for a moment before.
#[tokio::test]
async fn nothing_is_said_about_the_holders_of_an_object_that_nobody_asked_for() {
    let mut moved = entries();
    for entry in &mut moved {
        if let NativeEntry::Lock(lock) = entry
            && lock.session_id != 42
        {
            lock.resource.associated_entity_id = "777".into();
        }
    }
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let mut current = reader(replies(endpoint(moved.clone()), endpoint(moved)), CollectionBudget::default());
    let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    let [point] = object_points(&observed.frame.rows, "55")[..] else { panic!() };
    assert_eq!(point.availability, MssqlObjectLockAvailability::Limited);
    assert!(point.resource.is_none() && point.blockers.is_empty() && !point.snapshot_complete);
    let [other] = object_points(&observed.frame.rows, "42")[..] else { panic!() };
    assert_eq!(other.availability, MssqlObjectLockAvailability::Observed, "its own object was asked for");
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

/// The server lists only the locks on these objects, so none may be missing.
#[tokio::test]
async fn the_list_is_asked_for_every_object_that_one_of_the_sessions_waits_for() {
    for (gatekeeper, asked) in [
        ("OBJECT: 9:-7:2 ", "<object database=\"7\" id=\"245575913\"/><object database=\"9\" id=\"-7\"/></activity>"),
        ("KEY: 7:72057594043432960 (8194443284a0)", "/><object database=\"7\" id=\"245575913\"/></activity>"),
    ] {
        let mut values = replies(endpoint(entries()), endpoint(entries()));
        let sessions = values[SESSIONS].as_mut().unwrap();
        for (row, resource) in sessions.iter_mut().zip(["OBJECT: 7:245575913:0 [COMPILE]", gatekeeper]) {
            *row = replace(row, &[("wait_resource", Val::Text(resource.into()))]);
        }
        let lookup = lookup_of(sessions[0].clone()).await;
        let mut current = reader(values, CollectionBudget::default());
        current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        for list in [sql::query(), sql::settled()] {
            let call = current.session().calls.iter().find(|call| call.sql == list).unwrap();
            let sent = |parameter: &SqlParameter| matches!(parameter, SqlParameter::Text(xml) if xml.ends_with(asked));
            assert!(call.parameters.iter().any(sent), "{gatekeeper}: {:?}", call.parameters);
        }
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

/// The columns of the list were checked on Enterprise 2022 only. Another edition names the blocker without it.
#[tokio::test]
async fn another_edition_names_the_blocker_and_isnt_asked_for_its_schema_locks() {
    let mut values = replies(endpoint(entries()), endpoint(entries()));
    values.truncate(FIRST_LOCKS);
    let server = (2, 16, None);
    let mut current = reader(from_server(server, values), CollectionBudget::default());
    let lookup = lookup_from(server, waiter()).await;
    let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(current.query_count(), 11);
    assert!(object_points(&observed.frame.rows, "55").is_empty());
    assert!(observed.frame.rows.iter().any(|row| row.key.session.id == "55"));
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

/// The schema change also keeps a batch from being compiled, and until then SQL Server names no statement of it.
#[tokio::test]
async fn a_request_that_waits_before_its_first_statement_still_finds_its_blocker() {
    let compiling = without_statement(&actors()[0]);
    let lookup = lookup_of(compiling.clone()).await;
    for now in [compiling, actors()[0].clone()] {
        let check = participant(position(&actors(), "42"), &now);
        let checked = check.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
        let mut locks = endpoint(entries());
        locks[1] = fields(&locks[1], &checked);
        let mut values = replies(locks.clone(), locks);
        values[4].as_mut().unwrap()[0] = now;
        values[CHECK] = Ok(vec![check]);
        let mut current = reader(values, CollectionBudget::default());
        let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!(read.outcome.binding, FocusedRequestBinding::Matched);
        assert_eq!(read.request_end, BlockingRequestState::SameStatement);
        assert_eq!(read.closure.status, BlockingClosureStatus::Observed);
        assert!(qualified_cascade(&read.frame.rows));
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn real_native_settlement_mutations_cannot_be_repaired_by_the_equal_original_frame_or_final_database_context() {
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    for fault in ["transaction", "object", "resource", "mode", "edge", "actor", "mars", "hidden", "convert"] {
        let first = endpoint(entries());
        let mut last = endpoint(entries());
        if matches!(fault, "actor" | "mars" | "hidden") {
            last[2] = match fault {
                "actor" => fields(&last[2], &[("native_login", Val::Text("2020-01-01T07:00:01".into()))]),
                "mars" => fields(&last[2], &[("current_requests", Val::Int(2))]),
                _ => fields(&last[2], &[("checked_session_id", Val::Null)]),
            };
        } else {
            let mut changed = entries();
            match fault {
                "edge" => {
                    let NativeEntry::Task(task) = &mut changed[4] else { panic!() };
                    task.blocking_session_id = Some(66);
                }
                _ => {
                    let NativeEntry::Lock(lock) = &mut changed[2] else { panic!() };
                    match fault {
                        "transaction" => {
                            lock.transaction.as_mut().unwrap().begun_without_offset = "2020-01-01T07:58:31".into()
                        }
                        "object" => lock.resource.created_without_offset = Some("2020-01-01T05:59:59".into()),
                        "resource" => lock.resource.lock_partition = 1,
                        "mode" => lock.mode = Some("Sch-S".into()),
                        _ => lock.status = Some("CONVERT".into()),
                    }
                }
            }
            last = endpoint(changed);
        }
        let mut current = reader(replies(first, last), CollectionBudget::default());
        let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert!(!qualified_cascade(&observed.frame.rows), "{fault}");
        assert_eq!(observed.frame.rows.len(), 3);
        assert_eq!(current.query_count(), 13);
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn an_intent_shared_victim_reaches_the_schema_wait_in_its_existing_native_blocking_closure() {
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let mut native = entries();
    let NativeEntry::Lock(lock) = &mut native[0] else { panic!() };
    lock.mode = Some("IS".into());
    let mut first = endpoint(native.clone());
    let mut last = endpoint(native);
    for rows in [&mut first, &mut last] {
        rows[1] = fields(&rows[1], &[("checked_wait_type", Val::Text("LCK_M_IS".into()))]);
    }
    let mut values = replies(first, last);
    let Ok(rows) = &mut values[4] else { panic!() };
    rows[0] = fields(&rows[0], &[("wait_type", Val::Text("LCK_M_IS".into()))]);
    let Ok(final_check) = &mut values[CHECK] else { panic!() };
    final_check[0] = fields(&final_check[0], &[("checked_wait_type", Val::Text("LCK_M_IS".into()))]);
    let mut current = reader(values, CollectionBudget::default());
    let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert!(qualified_cascade(&observed.frame.rows));
    assert_eq!(
        object_points(&observed.frame.rows, "42")[0].requested_mode,
        Some(MssqlObjectLockMode::Other("IS".into()))
    );
    assert_eq!(current.query_count(), 13);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn permission_denial_and_a_native_prefix_remain_original_gaps_instead_of_healthy_absence() {
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let denied = vec![fields(&endpoint(Vec::new())[0], &[("population_visible", Val::Bool(false))])];
    let mut current = reader(replies(denied.clone(), denied), CollectionBudget::default());
    let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(
        object_points(&observed.frame.rows, "42")[0].availability,
        MssqlObjectLockAvailability::PermissionDenied
    );
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    let budget = CollectionBudget::default();
    let mut prefix = entries();
    while prefix.len() <= MAX_FOCUSED_LOCK_SNAPSHOT_ROWS as usize {
        prefix.push(NativeEntry::Lock(Box::new(native_lock(66, "IX", "GRANT", 1000 + prefix.len() as u64))));
    }
    for (first, last) in [(prefix.clone(), prefix.clone()), (prefix.clone(), entries()), (entries(), prefix)] {
        let mut current = reader(replies(endpoint(first), endpoint(last)), budget.clone());
        let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        let point = object_points(&observed.frame.rows, "42")[0];
        assert!(point.availability == MssqlObjectLockAvailability::Limited || !point.snapshot_complete);
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

/// SQL Server gives the locks in the order in which it finds them.
#[tokio::test]
async fn the_order_of_the_list_changes_nothing_in_the_answer() {
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let mut in_order = entries();
    in_order.push(NativeEntry::Lock(Box::new(native_lock(42, "IS", "WAIT", 41))));
    let mut answers = Vec::new();
    for turns in 0..in_order.len() {
        let mut turned = in_order.clone();
        turned.rotate_left(turns);
        turned.reverse();
        let mut current =
            reader(replies(endpoint(in_order.clone()), endpoint(turned.clone())), CollectionBudget::default());
        let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
        answers.push(observed.frame.rows);
        let mut current = reader(replies(endpoint(turned), endpoint(in_order.clone())), CollectionBudget::default());
        let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
        answers.push(observed.frame.rows);
    }
    let modes = object_points(&answers[0], "42").iter().map(|point| point.requested_mode.clone()).collect::<Vec<_>>();
    assert_eq!(modes, [MssqlObjectLockMode::Other("IS".into()), MssqlObjectLockMode::SchemaStability].map(Some));
    assert!(answers.iter().all(|answer| *answer == answers[0]));
}

/// So the statement doesn't list them. A job with a lock on every table would leave no room for the wait and its blocker.
#[tokio::test]
async fn locks_on_other_tables_say_nothing_about_the_chain() {
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let budget = CollectionBudget::default();
    let mut points = Vec::new();
    for others in [0, 3] {
        let mut locks = entries();
        locks.extend((0..others).map(|other| {
            let mut lock = native_lock(66, "X", "GRANT", 1000 + other);
            lock.resource.associated_entity_id = (20_000 + other).to_string();
            NativeEntry::Lock(Box::new(lock))
        }));
        let mut current = reader(replies(endpoint(locks.clone()), endpoint(locks)), budget.clone());
        let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert!(qualified_cascade(&observed.frame.rows));
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
        let of = |session| object_points(&observed.frame.rows, session).into_iter().cloned().collect::<Vec<_>>();
        points.push([of("42"), of("55")].concat());
    }
    let [alone, beside] = &points[..] else { panic!("two looks") };
    assert_eq!(beside[0].snapshot_rows, alone[0].snapshot_rows + 3);
    let without_count = |point: &MssqlObjectLockPoint| MssqlObjectLockPoint { snapshot_rows: 0, ..point.clone() };
    assert_eq!(
        beside.iter().map(without_count).collect::<Vec<_>>(),
        alone.iter().map(without_count).collect::<Vec<_>>()
    );
}

/// A distributed transaction can keep its locks after its last session has left. SQL Server calls its holder session -2.
#[tokio::test]
async fn a_transaction_that_no_session_has_keeps_the_answer_open_and_the_other_holder_named() {
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let mut entries = entries();
    let Some(NativeEntry::Task(wait)) = entries.last() else { panic!("the wait of 55 for 66") };
    let for_nobody = NativeTask { blocking_session_id: Some(-2), ..wait.clone() };
    entries.push(NativeEntry::Task(for_nobody));
    let mut current = reader(replies(endpoint(entries.clone()), endpoint(entries)), CollectionBudget::default());
    let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    let point = object_points(&observed.frame.rows, "55")[0];
    assert!(!point.blockers_complete);
    let named = point.blockers.iter().map(|blocker| blocker.context.owner.session().unwrap().id);
    assert_eq!(named.collect::<Vec<_>>(), ["66"]);
}

/// An empty list would look as if the request waited for nothing.
#[tokio::test]
async fn a_server_that_refuses_the_list_of_its_locks_says_so_instead_of_naming_none() {
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let refused = || {
        let mut rows = endpoint(Vec::new());
        rows[0] = fields(&rows[0], &[("list", Val::Text("refused".into()))]);
        rows
    };
    for (first, last) in [(refused(), refused()), (endpoint(entries()), refused())] {
        let mut current = reader(replies(first, last), CollectionBudget::default());
        let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        let point = object_points(&observed.frame.rows, "42")[0];
        assert_eq!(point.availability, MssqlObjectLockAvailability::PermissionDenied);
        assert!(!point.blockers_complete);
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_list_of_locks_whose_stop_nobody_confirms_ends_the_read_and_stays_unconfirmed() {
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    for position in [FIRST_LOCKS, LAST_LOCKS] {
        let mut values = replies(endpoint(entries()), endpoint(entries()));
        values[position] = Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        let mut current = reader(values, CollectionBudget::default());
        current.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
        let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        assert_eq!(current.query_count(), position as u32 + 2);
        assert_eq!(current.close().await, SourceShutdown::Unconfirmed);
    }
}

#[tokio::test]
async fn ordinary_blocking_and_a_tighter_native_evidence_budget_preserve_existing_acquisition_without_extra_dispatches()
{
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let mut ordinary = reader(
        crate::activity::reads::held::blocking::fixture::replies(
            vec![
                crate::activity::reads::held::blocking::fixture::waiter(),
                crate::activity::reads::held::blocking::fixture::owner(),
            ],
            true,
            true,
        ),
        CollectionBudget::default(),
    );
    let observed = ordinary.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(ordinary.query_count(), 11);
    assert!(object_points(&observed.frame.rows, "42").is_empty());
    assert_eq!(ordinary.close().await, SourceShutdown::Quiescent);
    let mut values = replies(endpoint(entries()), endpoint(entries()));
    values.truncate(FIRST_LOCKS);
    let budget = CollectionBudget { max_snapshot_rows: 3, ..Default::default() };
    let mut limited = reader(values, budget);
    let observed = limited.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(limited.query_count(), 11);
    assert_eq!(observed.frame.rows.len(), 3);
    assert!(object_points(&observed.frame.rows, "42").is_empty());
    assert_eq!(limited.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_lost_original_lease_fences_every_subsequent_selected_dispatch() {
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    for retired_after in [7, 11, 12, 13] {
        let values = replies(endpoint(entries()), endpoint(entries()));
        let io = FakeRead::new(values).with_generation(1).change_generation_at(retired_after);
        let mut current = ActivityReader::new(
            io,
            crate::activity::reads::held::ReadOptions {
                budget: CollectionBudget::default(),
                identity: crate::activity::reads::held::IdentityDetail::Endpoint,
            },
            "fixture.invalid".into(),
            1433,
        );
        let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{retired_after}");
        assert_eq!(current.query_count(), retired_after, "no native dispatch after the original lease changed");
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
    let mut values = replies(endpoint(entries()), endpoint(entries()));
    values[TEXTS] = Ok(Vec::new()); // The texts are missing, and everything else still stands.
    let io = FakeRead::new(values).with_generation(1);
    let mut current = ActivityReader::new(
        io,
        crate::activity::reads::held::ReadOptions {
            budget: CollectionBudget::default(),
            identity: crate::activity::reads::held::IdentityDetail::Endpoint,
        },
        "fixture.invalid".into(),
        1433,
    );
    let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert!(qualified_cascade(&observed.frame.rows));
    assert!(
        observed
            .frame
            .rows
            .iter()
            .filter(|point| point.key.request.is_some())
            .all(|point| !point.statement.is_available())
    );
    assert_eq!(current.query_count(), 13);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn the_documented_granted_status_uses_the_same_existing_mode_proof() {
    let mut native = entries();
    for entry in &mut native {
        if let NativeEntry::Lock(lock) = entry
            && lock.status.as_deref() == Some("GRANT")
        {
            lock.status = Some("GRANTED".into());
        }
    }
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let mut current = reader(replies(endpoint(native.clone()), endpoint(native)), CollectionBudget::default());
    let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert!(qualified_cascade(&observed.frame.rows));
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn too_many_requested_lock_points_keep_the_existing_native_actor_without_selecting_one_resource_or_exceeding_the_shared_record_cap()
 {
    let mut native = entries();
    for context in 1..=65 {
        let mut lock = native_lock(42, "Sch-S", "WAIT", 2000 + context as u64);
        lock.execution_context_id = Some(context);
        native.push(NativeEntry::Lock(Box::new(lock)));
    }
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let mut current = reader(replies(endpoint(native.clone()), endpoint(native)), CollectionBudget::default());
    let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(observed.frame.rows.len(), 3);
    assert_eq!(object_points(&observed.frame.rows, "42")[0].availability, MssqlObjectLockAvailability::Limited);
    assert!(observed.frame.rows.iter().all(culprit_protocol::activity::ActivityFrameParticipant::is_valid));
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

/// Another login under the same session number is another program, whose requests say nothing about this one.
#[tokio::test]
async fn the_requests_of_a_waiter_are_all_known_only_for_its_own_login() {
    let lookup = crate::activity::reads::held::blocking::fixture::native_lookup().await;
    let mut first = endpoint(entries());
    first[1] = fields(&first[1], &[("native_login", Val::Text("2020-01-01T07:00:01".into()))]);
    let mut current = reader(replies(first, endpoint(entries())), CollectionBudget::default());
    let observed = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    let complete = |session| object_points(&observed.frame.rows, session)[0].waiter_complete_request_population;
    assert!(!complete("42"));
    assert!(complete("55"));
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}
