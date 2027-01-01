//! A request that waits for a page, with the writers and the task that may hold it.
use crate::{
    activity::{MssqlActivityPoint, session_context::MssqlSessionContext},
    catalog::index_operations::{MssqlIndexCounter, MssqlIndexIdentity, MssqlIndexOperations},
    read_sources::activity::PAGE_WAIT_TARGETS,
    request_work::{
        original::redact_showplan_payload,
        page_waits::{
            MSSQL_SHARED_TEMPDB_DATABASE_KIND, MSSQL_TEMPDB_PRIMARY_FILE_KIND, MappedPageIdentity, MappedPageTarget,
            MssqlPageTaskWait, NativePageWait, NativePageWaitSnapshot, PageHeaderFacts, PageIndexOperationRelation,
            PageIndexOperations, PageReadOnce, PageScopeAdmission, PageTargetIdentityBasis, PageTargetScope,
            PageWaitAddress, PageWaitObject, PageWaitObservation, PageWaitRecheck, PageWaitRelation, PageWaitRequest,
            PageWaitRequestState, PageWaitResolution, PageWaitTargetKind,
            focus::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
            holders::{
                MssqlPageTaskHolder, MssqlPageTaskHolderPoint, MssqlPageTaskIdentity, NativeHolderObservation,
                PageTaskHolderRelation, PageTaskHolderTargetCheck,
            },
            writers::{
                MssqlPageWriteAccess, MssqlPageWritePlanProof, NativeWriterObservation, PageWaitWriterCandidate,
                PageWaitWriterRequest, PageWriteOperation, PageWriterTargetState,
            },
        },
    },
};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, CaptureIdentity, CaptureRevision, Counter, EngineId, NativeActivityIdentity,
    NativeIdentity, Profile, SharedResourceIdentity, SharedResourceKind,
    identity::DatabaseIdentity,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_mssql_portable::{PROFILE, reports::page_writers::PageWriterRelation};
use culprit_protocol::{
    ActivityWaitOwner, CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    REPRESENTATION_VERSION, SourcePartition, TelemetryStream, UnknownWaitOwner,
    activity::{
        ACTIVITY_SESSIONS_SOURCE, ActivityBlockingStatus, ActivityCounters, ActivityRequestFocus, ActivityWait,
        ActivityWaitFocus, RequestSession,
    },
    batch_id,
};
use serde::de::DeserializeOwned;
use serde_json::json;

pub const SOURCE: &str = PAGE_WAIT_TARGETS.id;

/// A running request of the database `sample`.
pub fn request(id: &str) -> MssqlActivityPoint {
    MssqlActivityPoint {
        session_context: None,
        blocking_status: ActivityBlockingStatus::Known,
        waiting_on_lock: None,
        key: ActivityKey {
            session: NativeActivityIdentity { id: id.into(), generation: "2020-01-01T07:00:00.1533333".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "request-1".into() }),
            transaction: None,
        },
        idle: false,
        scope: ActivityScopeBasis::RequestDatabase,
        state: "running".into(),
        database: Some("sample".into()),
        command: Some("SELECT".into()),
        last_request_age_ms: None,
        open_transactions: Some(0),
        elapsed_ms: Some(culprit_model::Counter::new(100_000)),
        transaction_age_ms: None,
        session_counters: ActivityCounters::default(),
        request_counters: Some(ActivityCounters {
            cpu_ms: Some(culprit_model::Counter::new(0)),
            logical_reads: Some(culprit_model::Counter::new(0)),
            ..ActivityCounters::default()
        }),
        wait: None,
        query_hash: None,
        statement_identity: None,
        code: None,
        client: None,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        previous: None,
        statement_maintenance: None,
    }
}

/// The receipt of the row with this key.
/// The activity roster and the measured page are independently captured originals.
pub fn reference(key: NativeRecordIdentity, ordinal: u32) -> DiagnosticEvidenceRef {
    let stream = key.stream();
    let (frame, sequence) = match stream {
        TelemetryStream::ActivityObservations => ("original-roster", "1"),
        TelemetryStream::OperationalSamples => ("measured-page", "2"),
        TelemetryStream::QueryRuntime => ("finished-hour", "3"),
        _ => panic!("no question of SQL Server joins rows of this stream"),
    };
    DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: CaptureIdentity {
            observation_id: frame.into(),
            revision: Some(CaptureRevision {
                outbox_id: "page-fixture".into(),
                owner_epoch: "1".into(),
                sequence: sequence.into(),
            }),
        },
        batch_id: batch_id(frame, stream).unwrap(),
        manifest_sha256: digest(format!("{frame}-manifest").as_bytes()).into(),
        source_scope_id: digest(format!("{frame}-scope").as_bytes()),
        stream,
        native_key: key,
        record_id: digest(format!("{frame}-{ordinal}").as_bytes()).into(),
        payload_sha256: digest(b"payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: ordinal,
    }
}

fn resource() -> ObservedWaitResource {
    ObservedWaitResource {
        kind: WaitResourceKind::MemoryPage,
        native: NativeIdentity::new("5:1:42").qualified("source", "sys.dm_exec_requests.wait_resource"),
    }
}

/// Page 42 of the clustered index of `dbo.orders`.
pub fn target() -> MappedPageTarget {
    MappedPageTarget {
        scope: PageTargetScope::RequestDatabase,
        identity_basis: PageTargetIdentityBasis::LocalDatabaseFileEpoch,
        database: NativeIdentity::new("5").qualified("database_guid", "native-database-guid"),
        file: NativeIdentity::new("1").qualified("file_guid", "native-file-guid"),
        header: PageHeaderFacts {
            database_id: 5,
            file_id: 1,
            page_id: 42,
            header_version: Some(1),
            page_type: Some(2),
            level: Some(0),
            object_id: Some("128".into()),
            index_id: Some("1".into()),
            partition_id: None,
            allocation_unit_id: Some("72057594000000001".into()),
            lsn: Some("00000001:00000020:0001".into()),
            next_file_id: None,
            next_page_id: None,
        },
        kind: PageWaitTargetKind::IndexLeaf,
        object: Some(PageWaitObject {
            native: NativeIdentity::new("128"),
            schema: "dbo".into(),
            name: "orders".into(),
            index_name: Some("orders_id".into()),
        }),
        object_lookup: None,
    }
}

/// Session 42 waits a second for that page. The server doesn't say who holds the latch.
pub fn observation() -> NativePageWait {
    let resource = resource();
    let mut request = request("42");
    request.wait = Some(ActivityWait {
        class: None,
        native_type: Some("PAGELATCH_EX".into()),
        elapsed_ms: Some(culprit_model::Counter::new(1000)),
        owners: vec![ActivityWaitOwner::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::UntrackedLatch }],
        resources: None,
        identified_resources: vec![resource.clone()],
    });
    NativePageWait {
        source: SOURCE.into(),
        observed_from: "2026-11-13T10:00:00.200000Z".into(),
        observed_until: "2026-11-13T10:00:00.800000Z".into(),
        request,
        task_wait: None,
        before_check: Some(PageWaitRecheck {
            observed_at: "2026-11-13T10:00:00.3Z".into(),
            request: PageWaitRequestState::SameStatement,
            wait: PageWaitRelation::OriginalObserved,
        }),
        after_check: Some(PageWaitRecheck {
            observed_at: "2026-11-13T10:00:00.7Z".into(),
            request: PageWaitRequestState::SameStatement,
            wait: PageWaitRelation::OriginalObserved,
        }),
        statement_identity: Some(NativeIdentity::new("native-sql-handle").qualified("statement_start_offset", "0")),
        plan_identity: Some(NativeIdentity::new("native-plan-handle")),
        resource,
        observed_address: Some(PageWaitAddress { database_id: 5, file_id: 1, page_id: 42 }),
        resolution: PageWaitResolution::ObservedAtBothBounds,
        target: Some(Box::new(target())),
        index_operations: None,
        read_once: None,
    }
}

pub fn snapshot() -> NativePageWaitSnapshot {
    NativePageWaitSnapshot {
        source: SOURCE.into(),
        observed_from: "2026-11-13T10:00:00.100000Z".into(),
        observed_until: "2026-11-13T10:00:00.900000Z".into(),
        observations: vec![observation()],
    }
}

/// The same wait on a page of tempdb, which belongs to the instance and not to one database.
pub fn shared_observation() -> NativePageWait {
    let mut row = observation();
    row.resource.native.id = "2:1:42".into();
    row.request.wait.as_mut().unwrap().identified_resources = vec![row.resource.clone()];
    row.observed_address.as_mut().unwrap().database_id = 2;
    let resource = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-machine"),
        native: NativeIdentity::new("native-instance"),
    };
    let scope = PageTargetScope::SharedResource {
        context: Box::new(NativeReadContext {
            target: CollectionTarget::Shared(resource.clone()),
            partition: SourcePartition::InstanceLocal {
                member: Some(resource),
                epoch: Some("native-process-epoch".into()),
            },
            observed_from: "2026-11-13T10:00:00.100000Z".into(),
            observed_until: "2026-11-13T10:00:00.800000Z".into(),
            database_writable: None,
        }),
    };
    let target = row.target.as_mut().unwrap();
    target.header.database_id = 2;
    target.header.page_type = Some(11);
    target.header.object_id = None;
    target.header.index_id = None;
    target.header.partition_id = None;
    target.kind = PageWaitTargetKind::Pfs;
    target.object = None;
    let (database, file) = scope
        .bind_identities(
            NativeIdentity::new("2").qualified("native-tempdb-epoch", "native-tempdb-guid"),
            NativeIdentity::new("native-tempdb-file").qualified("create_lsn", "1"),
        )
        .unwrap();
    target.scope = scope;
    target.database = database;
    target.file = file;
    row
}

/// A wait on a page of tempdb's first file: one of the allocation maps at its start, or a page of a table's index.
pub fn primary_file_observation(kind: PageWaitTargetKind) -> NativePageWait {
    let (page_id, page_type) = match kind {
        PageWaitTargetKind::Pfs => (1, 11),
        PageWaitTargetKind::Gam => (2, 8),
        PageWaitTargetKind::Sgam => (3, 9),
        PageWaitTargetKind::IndexLeaf => (42, 2),
        _ => panic!("no test needs another kind"),
    };
    let mut row = shared_observation();
    row.resource.native.id = format!("2:1:{page_id}");
    row.request.wait.as_mut().unwrap().identified_resources = vec![row.resource.clone()];
    row.observed_address.as_mut().unwrap().page_id = page_id;
    let target = row.target.as_mut().unwrap();
    target.identity_basis = PageTargetIdentityBasis::LocalTempdbPrimaryFileEpoch;
    if kind == PageWaitTargetKind::IndexLeaf {
        let MappedPageTarget { header, object, .. } = self::target();
        (target.header, target.object) = (PageHeaderFacts { database_id: 2, ..header }, object);
    }
    target.header.page_id = page_id;
    target.header.page_type = Some(page_type);
    target.header.header_version = None;
    target.header.allocation_unit_id = None;
    target.kind = kind;
    target.database = NativeIdentity::new("2")
        .qualified("kind", MSSQL_SHARED_TEMPDB_DATABASE_KIND)
        .qualified("instance_epoch", "native-process-epoch")
        .qualified("database_created_without_offset", "2026-11-13T09:00:00.0000000")
        .qualified("database_guid", "native-tempdb-guid")
        .qualified("recovery_fork_guid", "native-tempdb-fork");
    target.file = NativeIdentity::new("1")
        .qualified("kind", MSSQL_TEMPDB_PRIMARY_FILE_KIND)
        .qualified("file_type", "0")
        .qualified("file_state", "0");
    bind_target(target);
    row
}

/// Bind the identities again after a test changed them.
pub fn bind_target(target: &mut MappedPageTarget) {
    let (database, file) = target.scope.bind_identities(target.database.clone(), target.file.clone()).unwrap();
    target.database = database;
    target.file = file;
}

/// Structurally valid controlled shared authority; no actual native read or production qualification is claimed.
pub fn shared_target(target: &MappedPageTarget, from: &str, until: &str) -> MappedPageTarget {
    let resource = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("private-unrelated-shared-machine"),
        native: NativeIdentity::new("private-unrelated-shared-instance"),
    };
    let scope = PageTargetScope::SharedResource {
        context: Box::new(NativeReadContext {
            target: CollectionTarget::Shared(resource.clone()),
            partition: SourcePartition::InstanceLocal {
                member: Some(resource),
                epoch: Some("controlled-shared-native-epoch".into()),
            },
            observed_from: from.into(),
            observed_until: until.into(),
            database_writable: None,
        }),
    };
    let (database, file) = scope.bind_identities(target.database.clone(), target.file.clone()).unwrap();
    let target = MappedPageTarget { scope, database, file, ..target.clone() };
    assert!(target.is_valid(), "the counterexample retains genuine bound shared context");
    target
}

/// A host that knows no engine but SQL Server.
impl RequestSession for MssqlSessionContext {
    fn profile_for_engine(engine: &EngineId) -> Option<&'static Profile> {
        (*engine == crate::ID).then_some(&PROFILE)
    }

    fn waits_between_statements(engine: &EngineId) -> bool {
        *engine == crate::ID
    }

    fn reads_one_as_a_chain(_: &EngineId) -> bool {
        false
    }
}

/// Session 42, with the times and the statement that a reader needs to look it up again.
pub fn identified_request() -> ActivityRequestFocus<MssqlActivityPoint> {
    let mut focus = writer().0.waiter.participant;
    let statement = crate::request_work::mssql_request_statement_identity("AB12", 0, -1, 5);
    assert!(statement.is_some());
    focus.original.key.request.as_mut().unwrap().generation = "2026-11-13T09:59:00.0000000".into();
    focus.original.statement_identity = statement.clone();
    focus.statement_identity = statement;
    focus.parent = reference(NativeRecordIdentity::Activity(focus.original.key.clone()), 0);
    focus
}

/// Session 43 inserts into the index whose page session 42 waits for.
/// The same page for a login that may not see its object. Only all of its numbers together tell it apart from others.
pub fn hide_object(target: &mut MappedPageTarget) {
    target.header.partition_id.get_or_insert_with(|| "72057594000000002".into());
    target.header.allocation_unit_id.get_or_insert_with(|| "72057594000000001".into());
    let id = target.header.object_id.clone().unwrap();
    target.object = None;
    target.object_lookup = Some(crate::request_work::object_lookup(id, target.header.database_id));
    target.kind = PageWaitTargetKind::Unclassified;
}

pub fn writer() -> (PageWaitWriterFocus<MssqlActivityPoint>, NativeReadContext, NativeWriterObservation) {
    let mut page = observation();
    let target = page.target.as_mut().unwrap();
    let object = target.object.as_mut().unwrap();
    object.native = object
        .native
        .clone()
        .qualified("created_without_offset", "2020-01-01T00:00:00.0000000")
        .qualified("modified_without_offset", "2020-01-01T00:00:00.0000000")
        .qualified("index_type", "1")
        .qualified("index_id", "1");
    page.request.statement_identity = page.statement_identity.clone();
    let parent = reference(NativeRecordIdentity::Activity(page.request.key.clone()), 0);
    let partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-machine"),
            native: NativeIdentity::new("native-member"),
        }),
        epoch: Some("native-epoch".into()),
    };
    let waiter = ActivityWaitFocus {
        participant: ActivityRequestFocus {
            parent: parent.clone(),
            target: DatabaseIdentity::server(crate::ID, "sample", "fixture.invalid", 1433, None).into(),
            partition: partition.clone(),
            database_writable: Some(true),
            source: ACTIVITY_SESSIONS_SOURCE.into(),
            epoch: Some("native-epoch".into()),
            original_observed_at: "2026-11-13T09:59:59Z".into(),
            original: page.request.clone(),
            statement_identity: page.statement_identity.clone(),
        },
        resource: page.resource.clone(),
    };
    let mut request = page.request.clone();
    request.key.session.id = "43".into();
    request.wait = None;
    request.statement = DefinitionPayload::sql_with_grammar("INSERT INTO dbo.orders VALUES (1)", PROFILE.grammar());
    request.command = Some("INSERT".into());
    let candidate = PageWaitWriterRequest {
        parent: reference(NativeRecordIdentity::Activity(request.key.clone()), 1),
        key: request.key.clone(),
        statement_identity: request.statement_identity.clone().unwrap(),
    };
    let focus = PageWaitWriterFocus {
        waiter,
        page: reference(NativeRecordIdentity::Operational { source: SOURCE.into(), key: page.key().unwrap() }, 0),
        address: page.observed_address.unwrap(),
        target: page.target.clone().unwrap(),
        candidates: vec![candidate.clone()],
    };
    let context = NativeReadContext {
        target: focus.waiter.participant.target.clone(),
        partition,
        observed_from: "2026-11-13T10:00:00Z".into(),
        observed_until: "2026-11-13T10:00:01Z".into(),
        database_writable: Some(true),
    };
    let mut writer = PageWaitWriterCandidate {
        parent: candidate.parent,
        request_state: PageWaitRequestState::SameStatement,
        request: Some(request),
        plan_identity: Some(NativeIdentity::new("native-plan")),
        plan: redact_showplan_payload("<ShowPlanXML/>"),
        relation: PageWriterRelation::TargetObjectWrite,
        binding: None,
    };
    assert!(focus.is_valid(), "original selectors require complete durable receipts");
    writer.binding = Some(
        MssqlPageWritePlanProof::new(
            &focus.target,
            &writer,
            digest(b"native-plan"),
            digest(b"native-statement"),
            vec![MssqlPageWriteAccess { node_id: 7, operation: PageWriteOperation::Insert }],
        )
        .unwrap(),
    );
    let row = NativeWriterObservation {
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        focus_key: focus.key().unwrap(),
        target_state: PageWriterTargetState::CurrentMapped,
        page: Some(Box::new(page)),
        candidates: vec![writer],
    };
    assert!(focus.is_valid());
    assert!(focus.accepts_observation(&context, &row));
    (focus, context, row)
}

/// Session 42 waits in a parallel task, and the server names the task of session 43 as the holder.
pub fn holder() -> (PageTaskHolderFocus<MssqlActivityPoint>, NativeReadContext, NativeHolderObservation) {
    let (writer_focus, mut context, writer) = writer();
    let mut original_page = *writer.page.unwrap();
    let resource = ObservedWaitResource {
        kind: WaitResourceKind::MemoryPage,
        native: NativeIdentity::new("5:1:42").qualified("source", "sys.dm_os_waiting_tasks.resource_description"),
    };
    let mut task = MssqlPageTaskWait {
        observed_at: original_page.observed_from.clone(),
        session_id: 42,
        request_id: original_page.request.key.request.as_ref().unwrap().id.parse().unwrap(),
        execution_context_id: 2,
        task_address: "0000000000000042".into(),
        wait_type: "PAGELATCH_EX".into(),
        wait_duration_ms: Some(culprit_model::Counter::new(1000)),
        resource,
        resource_address: Some("0000000000000044".into()),
        blocking_task_address: Some("0000000000000043".into()),
        blocking_session_id: Some(43),
        blocking_execution_context_id: Some(0),
    };
    original_page.resource = task.resource.clone();
    original_page.task_wait = Some(task.clone());
    let mut reference = writer_focus.page;
    reference.native_key =
        NativeRecordIdentity::Operational { source: original_page.source.clone(), key: original_page.key().unwrap() };
    let focus = PageTaskHolderFocus {
        participant: writer_focus.waiter.participant,
        page: reference,
        address: original_page.observed_address.unwrap(),
        task: task.clone(),
        target: original_page.target.clone(),
        original_observed_until: original_page.observed_until.clone(),
    };
    context.observed_from = "2026-11-13T10:01:00Z".into();
    context.observed_until = "2026-11-13T10:01:01Z".into();
    let mut page = original_page;
    page.observed_from = "2026-11-13T10:01:00.2Z".into();
    page.observed_until = "2026-11-13T10:01:00.8Z".into();
    page.before_check.as_mut().unwrap().observed_at = "2026-11-13T10:01:00.3Z".into();
    page.after_check.as_mut().unwrap().observed_at = "2026-11-13T10:01:00.7Z".into();
    task.observed_at = page.observed_from.clone();
    page.task_wait = Some(task.clone());
    let owner = writer.candidates[0].request.clone().unwrap();
    let holder = MssqlPageTaskHolder {
        relation: PageTaskHolderRelation::QualifiedRequest,
        matching_owner_rows: 1,
        task: Some(MssqlPageTaskIdentity {
            task_address: "0000000000000043".into(),
            session_id: Some(43),
            request_id: Some(owner.key.request.as_ref().unwrap().id.parse().unwrap()),
            execution_context_id: 0,
        }),
        request: Some(Box::new(owner)),
    };
    let before = MssqlPageTaskHolderPoint {
        observed_at: task.observed_at.clone(),
        database_writable: Some(true),
        request: PageWaitRequestState::SameStatement,
        wait: PageWaitRelation::OriginalObserved,
        holder: holder.clone(),
    };
    task.observed_at = "2026-11-13T10:01:00.9Z".into();
    let after = MssqlPageTaskHolderPoint { observed_at: task.observed_at.clone(), ..before.clone() };
    let observation = NativeHolderObservation {
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        focus_key: focus.key().unwrap(),
        target_state: PageWriterTargetState::CurrentMapped,
        final_target: Some(Box::new(PageTaskHolderTargetCheck {
            observed_at: "2026-11-13T10:01:00.85Z".into(),
            target: page.target.clone().unwrap(),
        })),
        page: Some(Box::new(page)),
        before,
        after_task: Some(task),
        after,
    };
    assert!(focus.accepts_observation(&context, &observation));
    (focus, context, observation)
}

/// The same after a poll of a whole server. The connection has the catalog of one database only, so the page was read once, and
/// nobody compares later what it belongs to.
pub fn holder_of_a_server() -> (PageTaskHolderFocus<MssqlActivityPoint>, NativeReadContext, NativeHolderObservation) {
    let (mut focus, mut context, mut row) = holder();
    let server = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-machine"),
        native: NativeIdentity::new("native-instance"),
    };
    let partition =
        SourcePartition::InstanceLocal { member: Some(server.clone()), epoch: focus.participant.epoch.clone() };
    let of_a_server = |request: &mut MssqlActivityPoint| request.scope = ActivityScopeBasis::InstanceMember;

    let participant = &mut focus.participant;
    participant.target = CollectionTarget::Shared(server.clone());
    participant.partition = partition.clone();
    participant.database_writable = None;
    of_a_server(&mut participant.original);

    of_a_server(&mut row.page.as_mut().unwrap().request);
    look_once(&mut focus, &mut row);

    (context.target, context.partition, context.database_writable) =
        (CollectionTarget::Shared(server), partition, None);
    for point in [&mut row.before, &mut row.after] {
        point.database_writable = None;
        of_a_server(point.holder.request.as_mut().unwrap());
    }
    row.focus_key = focus.key().unwrap();
    assert!(focus.accepts_observation(&context, &row));
    (focus, context, row)
}

/// The question belongs to one database, and the page is in tempdb, which everybody shares. So it was read once too.
pub fn holder_in_tempdb() -> (PageTaskHolderFocus<MssqlActivityPoint>, NativeReadContext, NativeHolderObservation) {
    let (mut focus, context, mut row) = holder();
    let page = row.page.as_mut().unwrap();
    let tasks = [&mut focus.task, page.task_wait.as_mut().unwrap(), row.after_task.as_mut().unwrap()];
    for resource in tasks.map(|task| &mut task.resource).into_iter().chain([&mut page.resource]) {
        resource.native.id = "2:1:42".into();
    }
    for address in [&mut focus.address, page.observed_address.as_mut().unwrap()] {
        address.database_id = 2;
    }
    look_once(&mut focus, &mut row);
    row.focus_key = focus.key().unwrap();
    assert!(focus.accepts_observation(&context, &row));
    (focus, context, row)
}

/// The page was read once, and nobody compares later what it belongs to.
fn look_once(focus: &mut PageTaskHolderFocus<MssqlActivityPoint>, row: &mut NativeHolderObservation) {
    let table = focus.target.take().and_then(|target| target.object);
    assert!(table.is_some());
    let page = row.page.as_mut().unwrap();
    let read_at = page.after_check.as_ref().unwrap().observed_at.clone();
    (page.target, page.resolution) = (None, PageWaitResolution::ReadOnce);
    page.read_once = Some(PageReadOnce::new(focus.address, read_at.clone(), read_at, table));
    let mut original = (**page).clone();
    original.observed_from = focus.task.observed_at.clone();
    original.observed_until = focus.original_observed_until.clone();
    original.task_wait = Some(focus.task.clone());
    focus.page.native_key =
        NativeRecordIdentity::Operational { source: original.source.clone(), key: original.key().unwrap() };
    (row.target_state, row.final_target) = (PageWriterTargetState::NotCompared, None);
}

/// The page wait together with the counters of the index that the page belongs to.
pub fn with_index_operations() -> NativePageWait {
    let mut row = observation();
    let target = row.target.as_mut().unwrap();
    target.header.partition_id = Some("9007199254740993".into());
    assert!(
        target
            .object
            .as_mut()
            .unwrap()
            .native
            .qualifiers
            .insert("native-file".into(), "point-private-canary".into())
            .is_none()
    );
    let counters = MssqlIndexOperations {
        identity: MssqlIndexIdentity {
            database_id: 5,
            object_id: 128,
            index_id: 1,
            partition_number: 1,
            hobt_id: None,
        },
        schema: Some("dbo".into()),
        object: Some("orders".into()),
        index: Some("orders_id".into()),
        object_type: Some("U".into()),
        engine_internal: Some(false),
        leading_key_is_identity: None,
        leading_key_default: None,
        optimize_for_sequential_key: None,
        counters: [
            (MssqlIndexCounter::PageLatchWaits, Some(Counter::new(3))),
            (MssqlIndexCounter::PageLatchWaitMs, Some(Counter::new(9_007_199_254_740_993))),
            (MssqlIndexCounter::PageIoLatchWaits, None),
            (MssqlIndexCounter::PageIoLatchWaitMs, Some(Counter::new(0))),
        ]
        .into(),
        reset: culprit_model::time::ResetMarker::Unknown,
    };
    row.index_operations = Some(PageIndexOperations::Observed {
        observed_at: "2026-11-13T10:00:00.5Z".into(),
        counters: Box::new(counters),
        partition_id: target.header.partition_id.clone(),
        object: target.object.as_ref().map(|object| object.native.clone()),
        relation: PageIndexOperationRelation::CheckedTarget,
    });
    assert!(row.is_valid());
    row
}

/// A request of the database `shop` that waits for page 4144, with that page read between two checks of the wait.
pub fn waiting<Request: PageWaitRequest + DeserializeOwned>(
    session: &str,
    kind: WaitResourceKind,
) -> PageWaitObservation<Request> {
    let resource = ObservedWaitResource {
        kind,
        native: NativeIdentity::new("7:1:4144").qualified("source", "native-request-wait-resource"),
    };
    let statement = culprit_model::plan::DefinitionPayload::sql_with_grammar(
        "SELECT payload FROM app.orders WHERE customer=9264",
        PROFILE.grammar(),
    );
    let request=serde_json::from_value(json!({
        "key":{"session":{"id":session,"generation":"2020-01-01T07:00:00.1533333"},"request":{"id":"0","generation":"native-request-1"}},
        "blocking_status":"known","idle":false,"scope":"request-database","state":"suspended","database":"shop",
        "open_transactions":0,"session_counters":{},"request_counters":{},
        "client":{"application":"private-app-label"},
        "wait":{"native_type":if kind==WaitResourceKind::MemoryPage {"PAGELATCH_EX"} else {"PAGEIOLATCH_SH"},
            "elapsed_ms":"1","owners":[{"kind":"unknown","native_id":"-5","reason":"untracked-latch"}],
            "identified_resources":[resource.clone()]},
        "statement":statement
    })).unwrap();
    let row = PageWaitObservation {
        task_wait: None,
        source: SOURCE.into(),
        observed_from: "2026-11-13T10:00:00.1Z".into(),
        observed_until: "2026-11-13T10:00:00.9Z".into(),
        request,
        before_check: Some(PageWaitRecheck {
            observed_at: "2026-11-13T10:00:00.2Z".into(),
            request: PageWaitRequestState::SameStatement,
            wait: PageWaitRelation::OriginalObserved,
        }),
        after_check: Some(PageWaitRecheck {
            observed_at: "2026-11-13T10:00:00.8Z".into(),
            request: PageWaitRequestState::SameStatement,
            wait: PageWaitRelation::OriginalObserved,
        }),
        statement_identity: Some(NativeIdentity::new("native-handle").qualified("statement_start_offset", "0")),
        plan_identity: None,
        index_operations: None,
        read_once: None,
        resource,
        observed_address: Some(PageWaitAddress { database_id: 7, file_id: 1, page_id: 4144 }),
        resolution: PageWaitResolution::ObservedAtBothBounds,
        target: Some(Box::new(MappedPageTarget {
            scope: PageTargetScope::RequestDatabase,
            identity_basis: PageTargetIdentityBasis::LocalDatabaseFileEpoch,
            database: NativeIdentity::new("7").qualified("instance_epoch", "native-epoch"),
            file: NativeIdentity::new("native-file-guid"),
            header: PageHeaderFacts {
                database_id: 7,
                file_id: 1,
                page_id: 4144,
                header_version: Some(1),
                page_type: Some(1),
                level: Some(0),
                object_id: Some("128".into()),
                index_id: Some("1".into()),
                partition_id: Some("9007199254740993".into()),
                allocation_unit_id: None,
                lsn: None,
                next_file_id: Some(0),
                next_page_id: Some(0),
            },
            kind: PageWaitTargetKind::IndexLeaf,
            object: Some(PageWaitObject {
                native: NativeIdentity::new("128"),
                schema: "app".into(),
                name: "orders".into(),
                index_name: Some("ix_orders".into()),
            }),
            object_lookup: None,
        })),
    };
    assert!(row.is_valid());
    row
}
