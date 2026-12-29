use super::{current_request_work_fixture as work, fixture::metadata as metadata_of_session};
use crate::activity::reads::roster::fixture::poll;
use crate::instance::fixture::{epoch, metadata};
use crate::plan_cache::reads::cache_entry_memory::fixture::AT;
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::request_work::execution_profile::NativeExecutionFocus;
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use culprit_model::{CaptureIdentity, CaptureRevision, NativeIdentity};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream, batch_id,
    request_work::NativeRequestOrigin,
};

pub const SELECTED_SQL: &str = "SELECT id FROM dbo.items WHERE secret='private-profile-literal'";

pub const XML: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM dbo.items WHERE secret='private-profile-literal'" QueryHash="0x0123456789ABCDEF" QueryPlanHash="0x0123456789ABCDEF"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="true" EstimateRows="100" EstimatedTotalSubtreeCost="1"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="999" ActualExecutions="1" ActualCPUms="987" /></RunTimeInformation><TableScan><Object Database="[shop]" Schema="[dbo]" Table="[items]"/><Predicate><ScalarOperator ScalarString="[secret]='private-profile-literal'"/></Predicate></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

/// A seek for the same value.
const SEEK: &str = r#"<SeekPredicates><SeekPredicateNew><SeekKeys><Prefix ScanType="EQ"><RangeColumns><ColumnReference Column="secret"/></RangeColumns><RangeExpressions><ScalarOperator ScalarString="'private-profile-literal'"/></RangeExpressions></Prefix></SeekKeys></SeekPredicateNew></SeekPredicates>"#;

pub fn cache(at: &str, generation: i64) -> NativeRow {
    let row = replace(
        &work::cache(at, generation),
        &[
            ("plan", Val::Text(XML.into())),
            ("plan_bytes", Val::Int((XML.encode_utf16().count() * 2) as i64)),
            ("statement", Val::Text(SELECTED_SQL.into())),
            ("statement_bytes", Val::Int((SELECTED_SQL.encode_utf16().count() * 2) as i64)),
            ("text_prefix", Val::Text(SELECTED_SQL.into())),
            ("source_text_bytes", Val::Int((SELECTED_SQL.encode_utf16().count() * 2) as i64)),
        ],
    );
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([("module_database_id", Val::Null), ("module_object_id", Val::Null), ("module_number", Val::Null)]);
    NativeRow::of(&fields)
}

pub fn guard() -> NativeRow {
    let row = work::point("2020-01-01T06:00:00.5Z");
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("row_kind", Val::Text("guard".into())),
        ("profiles_observed_from", Val::Text("2020-01-01T06:00:00.3Z".into())),
        ("session_established", Val::Bool(true)),
        ("request_count", Val::Int(1)),
        ("selected_database_id", Val::Int(7)),
        ("selected_database_name", Val::Text("shop".into())),
        ("reader_session_id", Val::Int(90)),
        ("reader_session_generation", Val::Text("2020-01-01T03:00:00.0030000".into())),
        ("database_updateability", Val::Text("READ_WRITE".into())),
        ("request_page_server_read_capability", Val::Int(2)),
    ]);
    NativeRow::of(&fields)
}

fn native_parent(origin: &NativeRequestOrigin) -> DiagnosticEvidenceRef {
    let capture = CaptureIdentity {
        observation_id: "controlled-native-execution-parent".into(),
        revision: Some(CaptureRevision {
            outbox_id: "controlled-native-execution-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let reference = DiagnosticEvidenceRef {
        origin: Default::default(),
        batch_id: batch_id(&capture.observation_id, TelemetryStream::ActivityObservations).unwrap(),
        capture,
        manifest_sha256: culprit_model::plan::digest(b"controlled-native-execution-manifest").into(),
        source_scope_id: culprit_model::plan::digest(b"controlled-native-execution-scope"),
        stream: TelemetryStream::ActivityObservations,
        native_key: NativeRecordIdentity::Activity(origin.as_origin().actor.clone()),
        record_id: culprit_model::plan::digest(b"controlled-native-execution-record").into(),
        payload_sha256: culprit_model::plan::digest(b"controlled-native-execution-payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    };
    assert!(reference.is_valid());
    reference
}

pub async fn native_focus() -> NativeExecutionFocus {
    native_focus_for_role(true).await
}
pub async fn native_focus_for_role(writable: bool) -> NativeExecutionFocus {
    native_focus_for_statement(writable, None).await
}
pub async fn native_focus_for_statement(writable: bool, statement: Option<&NativeIdentity>) -> NativeExecutionFocus {
    focus_on(work::native_origin_for_statement(writable, statement).await)
}
pub fn focus_on(origin: NativeRequestOrigin) -> NativeExecutionFocus {
    let parent = native_parent(&origin);
    NativeExecutionFocus { origin, parent }
}

pub fn layout(visible: bool, available: bool) -> NativeRow {
    NativeRow::of(&[
        ("metadata_visibility", Val::Bool(visible)),
        ("last_actual", Val::Int(1)),
        ("live_xml", Val::Int(1)),
        ("profiles", Val::Int(1)),
        ("thread_profiles", Val::Int(i64::from(available))),
        ("request_page_server_read_capability", Val::Int(2)),
    ])
}
pub fn task(at: &str, address: i64) -> NativeRow {
    replace(
        &crate::activity::reads::held::worker_starvation::fixture::row(3),
        &[
            ("observed_at", Val::Text(at.into())),
            ("session_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
            ("request_generation", Val::Text("2020-01-01T05:59:00.0030000".into())),
            ("transaction_id", Val::Null),
            ("transaction_start", Val::Null),
            ("sql_handle", Val::Text("AABB".into())),
            ("worker_task_address", Val::Text(format!("{address:016X}"))),
            ("worker_current_task_address", Val::Text(format!("{address:016X}"))),
            ("assigned_worker_address", Val::Text(format!("{:016X}", address + 100))),
            ("worker_execution_context_id", Val::Int(address)),
            ("blocking_session_id", Val::Int(0)),
            ("wait_type", Val::Text("CXCONSUMER".into())),
        ],
    )
}
pub fn profile(thread: i64, rows: i64) -> NativeRow {
    NativeRow::of(&[
        ("row_kind", Val::Text("profile".into())),
        ("profiles_observed_from", Val::Text("2020-01-01T06:00:00.3Z".into())),
        ("node_id", Val::Int(0)),
        ("thread_id", Val::Int(thread)),
        ("task_address", Val::Text(format!("{thread:016X}"))),
        ("physical_operator_name", Val::Text("Table Scan".into())),
        ("row_count", Val::Int(rows)),
        ("actual_read_row_count", Val::Int(rows)),
        ("estimate_row_count", Val::Int(100)),
        ("elapsed_time_ms", Val::Int(12)),
        ("cpu_time_ms", Val::Int(0)),
        ("logical_read_count", Val::Int(2)),
        ("physical_read_count", Val::Null),
        ("read_ahead_count", Val::Null),
        ("write_page_count", Val::Int(0)),
        ("end_of_scan_count", Val::Int(0)),
        ("scan_count", Val::Int(1)),
        ("rebind_count", Val::Int(0)),
        ("rewind_count", Val::Int(0)),
        ("open_time", Val::Int(0)),
        ("close_time", Val::Int(0)),
        ("database_id", Val::Int(7)),
        ("object_id", Val::Int(101)),
        ("index_id", Val::Int(0)),
    ])
}
/// The poll that finds the running statement, the answer about its work, and this one.
pub fn recordings() -> Vec<Answers> {
    let running = replace(
        &metadata_of_session(42),
        &[
            ("session_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
            ("request_generation", Val::Text("2020-01-01T05:59:00.0030000".into())),
            ("sql_handle", Val::Text("AABB".into())),
            ("wait_type", Val::Text("CXCONSUMER".into())),
            ("blocking_session_id", Val::Int(0)),
        ],
    );
    let ran = |text: &str| text.replace("private-profile-literal", CUSTOMER_VALUE);
    let (sql, xml) = (ran(SELECTED_SQL), ran(&XML.replace("</Predicate>", &format!("</Predicate>{SEEK}"))));
    let bytes = |text: &str| Val::Int((text.encode_utf16().count() * 2) as i64);
    let plan = replace(
        &cache(AT, 4),
        &[
            ("plan_bytes", bytes(&xml)),
            ("plan", Val::Text(xml)),
            ("statement_bytes", bytes(&sql)),
            ("source_text_bytes", bytes(&sql)),
            ("text_prefix", Val::Text(sql.clone())),
            ("statement", Val::Text(sql)),
        ],
    );
    let context = crate::plan_cache::reads::cached_statements::context(&plan).unwrap();
    let module = crate::plan_cache::reads::relational_inputs::fixture::binding_row(&context);
    let mut answers = poll(vec![running]);
    answers.extend([
        (&["AS metadata_visibility"] as &[_], vec![layout(true, true)]),
        (&["FROM sys.dm_exec_query_profiles p"], vec![profile(1, 1), profile(2, 9), guard()]),
        (&["worker.worker_address=task.worker_address"], vec![task(AT, 1), task(AT, 2)]),
        (&["sys.dm_exec_query_stats"], vec![plan]),
        (&["@plans xml"], vec![module]),
        (&["work_elapsed_ms"], vec![work::point(AT)]),
    ]);
    vec![answers]
}

pub fn replies() -> Vec<ReadResult<Vec<NativeRow>>> {
    vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![work::authority("2020-01-01T06:00:00Z", Some("READ_WRITE"))]),
        Ok(vec![work::point("2020-01-01T06:00:00.1Z")]),
        Ok(vec![task("2020-01-01T06:00:00.15Z", 1), task("2020-01-01T06:00:00.15Z", 2)]),
        Ok(vec![layout(true, true)]),
        Ok(vec![cache("2020-01-01T06:00:00.2Z", 4)]),
        Ok(vec![profile(1, 1), profile(2, 9007199254740993), guard()]),
        Ok(vec![task("2020-01-01T06:00:00.6Z", 1), task("2020-01-01T06:00:00.6Z", 2)]),
        Ok(vec![cache("2020-01-01T06:00:00.7Z", 4)]),
        Ok(vec![work::point("2020-01-01T06:00:00.8Z")]),
        Ok(vec![crate::plan_cache::reads::relational_inputs::fixture::binding_row(
            &crate::plan_cache::reads::cached_statements::context(&cache("2020-01-01T06:00:00.7Z", 4)).unwrap(),
        )]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![work::authority("2020-01-01T06:00:01Z", Some("READ_WRITE"))]),
    ]
}
