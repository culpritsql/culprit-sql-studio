use super::fixture::{STATEMENT, payload, plan_xml, replies, write_plan};
use super::*;
use crate::activity::reads::held::page_targets::fixture::{
    context, header, page_wait, participant, reader, successful_replies, without_objects,
};
use crate::activity::reads::held::page_targets::writers::plan;
use crate::request_work::page_waits::writers::{MssqlPageWriteAccess, PageWriteOperation, PageWriterTargetState};
use crate::row::{NativeRow, Val, lacks, replace};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use crate::sql_parameter::SqlParameter;
use crate::test_support::page_waits::hide_object;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{CaptureIdentity, CaptureRevision, Result};
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;
use culprit_protocol::{
    CollectionBudget, CollectionStop, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    REPRESENTATION_VERSION, SourcePartition, SourceShutdown, TelemetryStream, batch_id,
};

fn native_wire_size(row: &NativeWriterObservation, limit: usize) -> Result<usize> {
    let encoded = row.clone().map_requests(|point| {
        serde_json::json!({
            "key": point.key,
            "statement_identity": point.statement_identity,
            "statement": point.statement,
            "client": point.client,
            "wait_type": point.wait.as_ref().and_then(|wait| wait.native_type.as_deref()),
            "database": point.database,
        })
    });
    culprit_model::serialization::json_size(&encoded, limit).map_err(|_| CollectionStop::ByteLimit.error())
}

async fn writer_lookup() -> WriterLookup {
    let original = page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let waiter = crate::request_work::page_waits::capture::fixture::lookup(&original);
    let mut initial = reader(successful_replies(vec![original]));
    let (captured, _) = initial.read_page_wait_focus(&waiter, None).await.unwrap();
    assert_eq!(initial.close().await, SourceShutdown::Quiescent);
    let page = &captured.snapshot.observations[0];
    let candidate = crate::activity::reads::held::rows::record(&crate::activity::reads::held::fixture::metadata(43))
        .unwrap()
        .unwrap()
        .facts;
    let capture = CaptureIdentity {
        observation_id: "original-page-wait".into(),
        revision: Some(CaptureRevision {
            outbox_id: "focused-page-fixture".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let parent = DiagnosticEvidenceRef {
        origin: Default::default(),
        batch_id: batch_id(&capture.observation_id, TelemetryStream::ActivityObservations).unwrap(),
        capture,
        manifest_sha256: digest(b"original manifest").into(),
        source_scope_id: digest(b"original native scope"),
        stream: TelemetryStream::ActivityObservations,
        native_key: NativeRecordIdentity::Activity(candidate.key.clone()),
        record_id: digest(b"original-candidate").into(),
        payload_sha256: digest(b"original payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 1,
    };
    WriterLookup {
        waiter,
        key: digest(b"native-writer-focus"),
        address: page.observed_address.unwrap(),
        target: page.target.clone().unwrap(),
        candidates: vec![PageWaitWriterRequest {
            parent,
            key: candidate.key,
            statement_identity: candidate.statement_identity.unwrap(),
        }],
    }
}

#[tokio::test]
async fn writer_investigation_reads_only_original_handles_and_keeps_waiters_separate_from_planned_writers() {
    let focus = writer_lookup().await;
    let mut owner = reader(replies());
    let captured = owner.read_page_wait_writers(&focus, native_wire_size).await.unwrap().read;
    assert!(captured.observation.is_valid());
    let writer = &captured.observation.candidates[0];
    assert_eq!(writer.relation, PageWriterRelation::TargetObjectWrite);
    assert_eq!(
        writer.binding.as_ref().unwrap().accesses,
        [MssqlPageWriteAccess { node_id: 1, operation: PageWriteOperation::Insert }]
    );
    assert_eq!(writer.request.as_ref().unwrap().key.session.id, "43");
    assert_eq!(captured.observation.page.as_ref().unwrap().request.key.session.id, "42");
    let selected = &owner.session().calls[12];
    assert!(selected.sql.contains("sys.dm_exec_text_query_plan(b.plan_handle,b.begins,b.ends)"));
    assert!(!selected.sql.contains("sys.dm_exec_query_stats"));
    assert!(!selected.sql.contains("sys.dm_exec_plan_attributes"));
    assert!(selected.sql.contains("AS [statement_bytes]") && selected.sql.contains("END AS [statement]"));
    assert!(selected.sql.contains("AS [plan_bytes]") && selected.sql.contains("END AS [plan]"));
    assert!(
        matches!(&selected.parameters[0], SqlParameter::Text(xml) if xml.contains("session=\"43\"") && !xml.contains("session=\"42\""))
    );
    assert_eq!(owner.query_count(), 17);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    assert_eq!(owner.session().closed, 1);
}

#[tokio::test]
async fn a_login_that_sees_no_objects_learns_who_writes_but_not_whether_to_this_page() {
    let mut focus = writer_lookup().await;
    hide_object(&mut focus.target);
    let mut owner = reader(without_objects(replies()));
    let observation = owner.read_page_wait_writers(&focus, native_wire_size).await.unwrap().read.observation;
    assert!(observation.is_valid());
    assert_eq!(observation.target_state, PageWriterTargetState::CurrentMapped);
    let writer = &observation.candidates[0];
    assert_eq!((writer.relation, &writer.binding), (PageWriterRelation::UnnamedTarget, &None));
    assert!(writer.plan.is_available() && writer.request.as_ref().unwrap().statement.is_available());
    assert!(observation.page.unwrap().target.unwrap().object_lookup.is_some(), "the answer names the right");
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn changed_native_generations_or_plan_tokens_never_publish_a_write_binding() {
    let focus = writer_lookup().await;
    for field in ["checked_session_generation", "checked_request_generation", "checked_begin", "checked_plan_handle"] {
        let mut supplied = replies();
        let row = &supplied[13].as_ref().unwrap()[0];
        let value = if field == "checked_begin" {
            Val::Int(2)
        } else {
            Val::Text(if field == "checked_plan_handle" { "EF".repeat(64) } else { "2020-01-02T08:00:00".into() })
        };
        supplied[13] =
            Ok(vec![replace(row, &[(field, value)]), participant(1, &page_wait(42, "PAGELATCH_EX", "7:1:4144"))]);
        let mut owner = reader(supplied);
        let result = owner.read_page_wait_writers(&focus, native_wire_size).await.unwrap().read;
        assert!(result.observation.candidates[0].binding.is_none(), "{field}");
        assert_ne!(result.observation.candidates[0].relation, PageWriterRelation::TargetObjectWrite, "{field}");
        assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn extending_the_page_window_does_not_renew_a_replaced_waiter_plan_or_borrow_a_writer_plan() {
    let focus = writer_lookup().await;
    for change in ["none", "before-and-after", "after-only"] {
        let mut supplied = replies();
        for phase in [10, 13] {
            if change == "none" || change == "after-only" && phase == 10 {
                continue;
            }
            let points = supplied[phase].as_ref().unwrap();
            supplied[phase] = Ok(vec![
                points[0].clone(),
                replace(&points[1], &[("checked_plan_handle", Val::Text("EF".repeat(64)))]),
            ]);
        }
        let mut owner = reader(supplied);
        let captured = owner.read_page_wait_writers(&focus, native_wire_size).await.unwrap().read;
        let page = captured.observation.page.as_ref().unwrap();
        assert_eq!(page.plan_identity.is_some(), change == "none", "{change}");
        assert_eq!(page.statement_identity.as_ref(), focus.waiter.origin.as_origin().statement_identity);
        assert_eq!(captured.observation.target_state, PageWriterTargetState::CurrentMapped);
        assert_eq!(captured.observation.candidates[0].relation, PageWriterRelation::TargetObjectWrite);
        assert!(captured.observation.candidates[0].binding.is_some());
        assert_eq!(owner.query_count(), 17, "no new query to retain a plan link");
        assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn vanished_wait_or_changed_mapping_withholds_contemporary_writers_and_early_loss_skips_plans() {
    let focus = writer_lookup().await;
    for early in [true, false] {
        let mut supplied = replies();
        if early {
            let before = supplied[10].as_ref().unwrap();
            supplied[10] = Ok(vec![
                before[0].clone(),
                replace(&before[1], &[("checked_wait_type", Val::Null), ("checked_wait_resource", Val::Null)]),
            ]);
            supplied.truncate(11);
            supplied.push(Ok(vec![context()]));
        } else {
            supplied[15] = Ok(vec![replace(
                &header(0, 4144),
                &[("object_modified_without_offset", Val::Text("2020-01-02T00:00:00".into()))],
            )]);
        }
        let mut owner = reader(supplied);
        let captured = owner.read_page_wait_writers(&focus, native_wire_size).await.unwrap().read;
        assert_eq!(
            captured.observation.target_state,
            if early { PageWriterTargetState::NoLongerObserved } else { PageWriterTargetState::ChangedTarget }
        );
        assert!(
            captured
                .observation
                .candidates
                .iter()
                .all(|candidate| candidate.binding.is_none() && candidate.relation == PageWriterRelation::Unavailable)
        );
        if early {
            assert!(owner.session().calls.iter().all(|call| !call.sql.contains("dm_exec_text_query_plan")));
        }
        assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn nobody_reads_the_page_again_once_its_waiter_has_gone() {
    let focus = writer_lookup().await;
    let mut owner = reader(vec![Ok(vec![context()]), Ok(vec![context()]), Ok(vec![context()])]);
    let result = owner.read_page_wait_writers(&focus, native_wire_size).await.unwrap().read;
    assert_eq!(result.observation.target_state, PageWriterTargetState::NoLongerObserved);
    assert_eq!(owner.query_count(), 3, "the question already knows whom the page belongs to");
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn missing_current_index_catalog_name_is_unavailable_not_a_different_write_target() {
    let focus = writer_lookup().await;
    let mut supplied = replies();
    supplied[15] = Ok(vec![replace(&header(0, 4144), &[("index_name", Val::Null)])]);
    let mut owner = reader(supplied);
    let captured = owner.read_page_wait_writers(&focus, native_wire_size).await.unwrap().read;
    assert_eq!(captured.observation.target_state, PageWriterTargetState::Unavailable);
    assert_eq!(captured.observation.candidates[0].relation, PageWriterRelation::Unavailable);
    assert!(captured.observation.candidates[0].binding.is_none());
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn echoed_final_selectors_cannot_relabel_a_different_native_header_as_the_original_page() {
    let focus = writer_lookup().await;
    for (field, value) in [("database_id", 8), ("file_id", 2), ("page_id", 4145)] {
        let mut supplied = replies();
        // target_database_id/file_id/page_id still echo the original 7:1:4144 selector.
        supplied[15] = Ok(vec![replace(&header(0, 4144), &[(field, Val::Int(value))])]);
        let mut owner = reader(supplied);
        let error = owner
            .read_page_wait_writers(&focus, native_wire_size)
            .await
            .err()
            .expect("conflicting native coordinates must withhold every provisional binding");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage, "{field}");
        assert_eq!(owner.query_count(), 16, "no final metadata read after native header corruption");
        assert_eq!(owner.close().await, SourceShutdown::Quiescent);
        assert_eq!(owner.session().closed, 1);
    }
}

#[tokio::test]
async fn stricter_sql_plan_and_aggregate_limits_are_independent_and_never_reset_per_candidate() {
    let lookup = writer_lookup().await;
    let mut observation = NativeWriterObservation {
        observed_from: "2020-01-01T06:00:00Z".into(),
        observed_until: "2020-01-01T06:00:00Z".into(),
        focus_key: lookup.key.clone(),
        target_state: PageWriterTargetState::Unavailable,
        page: None,
        candidates: vec![unverified(&lookup.candidates[0])],
    };
    let budget = CollectionBudget { max_sql_bytes: 2048, max_plan_bytes: 1024, ..Default::default() };
    let limit = payload_allowance(&observation, &budget, native_wire_size).unwrap();
    assert_eq!(limit.statement, 2048);
    assert_eq!(limit.plan, 1024);
    let wide = CollectionBudget {
        page_bytes: 256 * 1024,
        max_sql_bytes: 64 * 1024,
        max_plan_bytes: 64 * 1024,
        ..Default::default()
    };
    let one = payload_allowance(&observation, &wide, native_wire_size).unwrap();
    observation.candidates = vec![observation.candidates[0].clone(); MAX_PAGE_WAIT_WRITER_CANDIDATES];
    let eight = payload_allowance(&observation, &wide, native_wire_size).unwrap();
    assert!(eight.statement < one.statement && eight.plan < one.plan);
    let mut owner = reader(replies());
    owner.fixture_options_mut().budget.max_plan_bytes = 1024;
    owner.fixture_options_mut().budget.validate().unwrap();
    assert!(write_plan().encode_utf16().count() * 2 > 1024);
    let supplied = owner.fixture_session_mut();
    // A real native length probe omits the oversized plan body; the exact length remains a fact.
    let mut scripted = replies();
    scripted[12] = Ok(vec![replace(&payload(STATEMENT, &write_plan()), &[("plan", Val::Null)])]);
    *supplied = FakeRead::new(scripted);
    let captured = owner.read_page_wait_writers(&lookup, native_wire_size).await.unwrap().read;
    assert!(matches!(
        captured.observation.candidates[0].plan,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
    ));
    assert!(captured.observation.candidates[0].binding.is_none());
    assert!(matches!(owner.session().calls[12].parameters[2], SqlParameter::Integer(1024)));
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn budget_cancellation_and_final_role_change_stop_the_same_owner_before_publication() {
    let focus = writer_lookup().await;
    let mut owner = reader(Vec::new());
    *owner.fixture_session_mut() = FakeRead::new(replies()).with_query_limit(10);
    assert_eq!(
        CollectionStop::from_error(&owner.read_page_wait_writers(&focus, native_wire_size).await.err().unwrap()),
        CollectionStop::QueryLimit
    );
    assert_eq!(owner.query_count(), 10);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    let mut owner = reader(Vec::new());
    *owner.fixture_session_mut() = FakeRead::new(replies()).pause_on_query(13);
    tokio::select! { biased; _=owner.read_page_wait_writers(&focus, native_wire_size)=>panic!("paused payload"),_=tokio::task::yield_now()=>{} }
    assert_eq!(owner.query_count(), 13);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
    assert_eq!(owner.session().closed, 1);
    let mut scripted = replies();
    scripted[16] = Ok(vec![replace(&context(), &[("updateability", Val::Text("READ_ONLY".into()))])]);
    let mut owner = reader(scripted);
    assert_eq!(
        CollectionStop::from_error(&owner.read_page_wait_writers(&focus, native_wire_size).await.err().unwrap()),
        CollectionStop::SourceChanged
    );
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn native_timeout_or_unconfirmed_cancellation_never_triggers_a_followup_read() {
    let focus = writer_lookup().await;
    for stop in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
        let mut scripted = replies();
        scripted[12] = Err(ReadError::Stopped(stop));
        let mut owner = reader(scripted);
        if stop == CollectionStop::CancellationUnconfirmed {
            owner.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
        }
        let error = owner.read_page_wait_writers(&focus, native_wire_size).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(owner.query_count(), 13);
        assert_eq!(
            owner.close().await,
            if stop == CollectionStop::CancellationUnconfirmed {
                SourceShutdown::Unconfirmed
            } else {
                SourceShutdown::Quiescent
            }
        );
        assert_eq!(owner.session().closed, 1);
    }
}

#[tokio::test]
async fn malformed_compact_locators_are_rejected_before_any_native_work() {
    let mut focus = writer_lookup().await;
    focus.candidates[0].statement_identity.qualifiers.insert("statement_start_offset".into(), "invalid".into());
    let mut owner = reader(vec![]);
    assert!(owner.read_page_wait_writers(&focus, native_wire_size).await.is_err());
    assert_eq!(owner.query_count(), 0);
}

#[tokio::test]
async fn selected_native_access_binding_distinguishes_read_other_unsupported_and_nested_plans() {
    let focus = writer_lookup().await;
    let native = crate::activity::reads::held::database_context::fixture::test_azure_authority(&context()).unwrap();
    let context = NativeReadContext {
        target: focus.waiter.origin.as_origin().target.clone(),
        partition: native.source_partition().unwrap(),
        observed_from: "2020-01-01T06:00:00Z".into(),
        observed_until: "2020-01-01T06:00:00Z".into(),
        database_writable: Some(true),
    };
    assert_eq!(
        plan::classify(&write_plan(), STATEMENT, &focus.target, &context).unwrap().relation,
        PageWriterRelation::TargetObjectWrite
    );
    let other = plan_xml(STATEMENT, "Clustered Index Insert", "Insert", "other");
    assert_eq!(
        plan::classify(&other, STATEMENT, &focus.target, &context).unwrap().relation,
        PageWriterRelation::OtherTarget
    );
    let read = plan_xml("SELECT id FROM dbo.orders", "Index Seek", "Index Seek", "orders")
        .replace("<Update>", "<IndexScan>")
        .replace("</Update>", "</IndexScan>");
    assert_eq!(
        plan::classify(&read, "SELECT id FROM dbo.orders", &focus.target, &context).unwrap().relation,
        PageWriterRelation::ReadOnlyPlan
    );
    for raw in [
        write_plan().replace("[shop]", "[other]"),
        write_plan().replace("NodeId=\"1\"", "NodeId=\"invalid\""),
        write_plan().replace("Clustered Index Insert", "Merge"),
        write_plan().replace("</QueryPlan>", "<UDF><QueryPlan/></UDF></QueryPlan>"),
        write_plan().replace("<QueryPlan>", "<QueryPlan><QueryPlan/>"),
        write_plan()
            .replace("<Statements>", "<Statements><StmtSimple StatementText=\"other\"><QueryPlan/></StmtSimple>"),
    ] {
        assert_ne!(
            plan::classify(&raw, STATEMENT, &focus.target, &context).unwrap().relation,
            PageWriterRelation::TargetObjectWrite
        );
    }
    assert_eq!(
        plan::classify(&write_plan(), "different statement", &focus.target, &context).unwrap().relation,
        PageWriterRelation::Unsupported
    );
    let missing_index = write_plan().replace(" Index=\"[PK_orders]\"", "");
    assert_eq!(
        plan::classify(&missing_index, STATEMENT, &focus.target, &context).unwrap().relation,
        PageWriterRelation::Unsupported,
        "missing index metadata is not proof of another target"
    );
}

#[tokio::test]
async fn a_plan_is_read_only_for_a_known_server_and_a_page_that_can_be_told_again() {
    let focus = writer_lookup().await;
    let native = crate::activity::reads::held::database_context::fixture::test_azure_authority(&context()).unwrap();
    let known = NativeReadContext {
        target: focus.waiter.origin.as_origin().target.clone(),
        partition: native.source_partition().unwrap(),
        observed_from: "2020-01-01T06:00:00Z".into(),
        observed_until: "2020-01-01T06:00:00Z".into(),
        database_writable: Some(true),
    };
    let unknown = NativeReadContext { partition: SourcePartition::Target, ..known.clone() };
    assert!(unknown.is_valid() && unknown.target.database().is_some());
    let mut unexplained = focus.target.clone();
    hide_object(&mut unexplained);
    unexplained.object_lookup = None;
    let stop = |target, context| match plan::classify(&write_plan(), STATEMENT, target, context) {
        Ok(access) => panic!("{:?}", access.relation),
        Err(error) => CollectionStop::from_error(&error),
    };
    assert!(plan::classify(&write_plan(), STATEMENT, &focus.target, &known).is_ok());
    assert_eq!(stop(&focus.target, &unknown), CollectionStop::InvalidPage);
    assert_eq!(stop(&unexplained, &known), CollectionStop::InvalidPage);
}

#[tokio::test]
async fn a_number_that_the_waiter_or_a_writer_lacks_is_named_once_and_the_binding_stays() {
    let focus = writer_lookup().await;
    let mut supplied = replies();
    let bad = |row: &NativeRow, column| replace(row, &[(column, Val::Int(-1))]);
    let waiter = supplied[1].as_ref().unwrap()[0].clone();
    supplied[1] = Ok(vec![bad(&waiter, "request_cpu_ms")]);
    let points = supplied[10].as_ref().unwrap().clone();
    supplied[10] = Ok(vec![bad(&bad(&points[0], "request_cpu_ms"), "request_writes"), points[1].clone()]);
    let mut owner = reader(supplied);
    let read = owner.read_page_wait_writers(&focus, native_wire_size).await.unwrap().read;
    let writer = &read.observation.candidates[0];
    assert_eq!(writer.relation, PageWriterRelation::TargetObjectWrite);
    assert_eq!(writer.request.as_ref().unwrap().request_counters.as_ref().unwrap().cpu_ms, None);
    let coverage = read.coverage();
    assert_eq!(coverage.unread_counts, [lacks("request_cpu_ms", 1), lacks("request_writes", 1)]);
    assert!(coverage.is_valid());
}
