use super::{
    ActivityRequestFocus, ActivityWaitFocus, CollectionDescription, CollectionTarget, DiagnosticEvidenceRef,
    SourcePartition, TelemetryStream,
};
use crate::telemetry::ActivityObservation;
use crate::telemetry::EngineFocus;
use crate::telemetry::{
    ActivityCompilationAdmissionFocusResult, ActivityWait, ActivityWaitFocusResult, CollectionRequest,
    CollectionSelection, DIAGNOSTIC_CONTROLLER_VERSION, SnapshotDataset, SourceObservation, StateSnapshotDescription,
};
use crate::telemetry::{NativeDataset, PageWaitObservation};
use culprit_model::identity::SessionLifecycle;
use culprit_model::{ActivityScopeBasis, NativeIdentity};
use culprit_model::{
    CaptureIdentity, CaptureRevision, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
use culprit_model::{
    plan::digest,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_mssql::request_work::page_waits::capture::{ActivityRequestSelector, AskedRequests};
use culprit_mssql::request_work::page_waits::{
    MssqlPageTaskWait, PageWaitRelation, PageWaitRequestState, PageWaitResolution,
};
use culprit_mssql::request_work::participant::MssqlRequestFocus;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::focus::{CompilationAdmissionMembership, FocusSourceState};
use culprit_protocol::ActivityWaitClass;
use culprit_protocol::collector_fleet::MissingIdentity;
use culprit_protocol::{CollectionBudget, REPRESENTATION_VERSION, batch_id};
use culprit_protocol::{CollectionSubject, NativeRecordIdentity};

fn focus() -> ActivityWaitFocus {
    let mut original = super::super::activity::tests::request("42");
    let resource = ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new("7:1:4144") };
    let statement_identity = NativeIdentity::new("native-statement").qualified("offset", "2");
    original.statement_identity = Some(statement_identity.clone());
    original.wait = Some(ActivityWait {
        class: None,
        native_type: Some("PAGELATCH_EX".into()),
        identified_resources: vec![resource.clone()],
        elapsed_ms: Some(culprit_model::Counter::new(1)),
        owners: vec![],
        resources: None,
    });
    let capture = CaptureIdentity {
        observation_id: "baseline".into(),
        revision: Some(CaptureRevision {
            outbox_id: "focus-fixture".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    ActivityWaitFocus {
        participant: ActivityRequestFocus {
            database_writable: None,
            partition: culprit_protocol::SourcePartition::Target,
            parent: DiagnosticEvidenceRef {
                origin: Default::default(),
                batch_id: batch_id(&capture.observation_id, TelemetryStream::ActivityObservations).unwrap(),
                capture,
                manifest_sha256: digest(b"manifest").into(),
                source_scope_id: digest(b"scope"),
                stream: TelemetryStream::ActivityObservations,
                native_key: NativeRecordIdentity::Activity(original.key.clone()),
                record_id: digest(b"record").into(),
                payload_sha256: digest(b"payload").into(),
                representation_version: REPRESENTATION_VERSION,
                row_ordinal: 0,
            },
            target: culprit_model::identity::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "sample",
                "fixture.invalid",
                1433,
                None,
            )
            .into(),
            source: "native-activity".into(),
            epoch: "native-epoch".into(),
            original_observed_at: "2020-01-01T00:00:00Z".into(),
            original,
            statement_identity: Some(statement_identity),
        },
        resource,
    }
}

#[test]
fn one_original_row_and_native_token_are_required_without_interpreting_provider_components() {
    let focus = focus();
    assert!(focus.is_valid());
    assert_eq!(serde_json::from_str::<ActivityWaitFocus>(&serde_json::to_string(&focus).unwrap()).unwrap(), focus);
    for field in ["parent-key", "statement", "wait", "resource", "scope", "database", "request"] {
        let mut changed = focus.clone();
        match field {
            "parent-key" => changed.participant.original.key.session.generation = "reused".into(),
            "statement" => {
                changed.participant.statement_identity = Some(NativeIdentity::new("different-token"));
            }
            "wait" => changed.participant.original.wait.as_mut().unwrap().native_type = None,
            "resource" => changed.resource.native.id = "7:1:4145".into(),
            "scope" => changed.participant.original.scope = ActivityScopeBasis::OtherDatabase,
            "database" => changed.participant.original.database = Some("another-db".into()),
            _ => {
                changed.participant.original.key.request = None;
                changed.participant.original.request_counters = None;
            }
        }
        assert!(!changed.is_valid(), "{field}");
    }
}

#[test]
fn original_request_and_wait_require_the_same_snapshot_clock_role_and_scope_receipt() {
    use crate::telemetry::activity_frame::tests::{references, source};

    let original = source(1);
    let snapshot = original.observation.activity().unwrap();
    let mut wait = focus();
    let row = wait.participant.original.clone();
    let receipt = references(&original, std::slice::from_ref(&row)).remove(0);
    wait.participant.parent = receipt.clone();
    wait.participant.source = original.source.clone();
    wait.participant.epoch = snapshot.epoch.clone().unwrap();
    wait.participant.database_writable = snapshot.database_writable;
    wait.participant.original_observed_at = snapshot.at.clone();
    assert!(wait.participant.matches_parent(&original, &row, &receipt));
    assert!(wait.matches_parent(&original, &row, &receipt));
    let reconstructed = ActivityRequestFocus::from_original(&original, &row, &receipt).unwrap().unwrap();
    assert_eq!(reconstructed.parent, receipt);
    assert_eq!(reconstructed.original_observed_at, snapshot.at);
    assert_eq!(reconstructed.database_writable, snapshot.database_writable);
    assert!(reconstructed.matches_parent(&original, &row, &receipt));
    let mut without_statement = row.clone();
    without_statement.statement_identity = None;
    let recorded = references(&original, std::slice::from_ref(&without_statement)).remove(0);
    let between = ActivityRequestFocus::from_original(&original, &without_statement, &recorded).unwrap().unwrap();
    assert!(between.matches_parent(&original, &without_statement, &recorded));
    assert!(!between.matches_parent(&original, &row, &recorded), "a statement can't be added to the recorded row");
    let mut added = between.clone();
    added.statement_identity = row.statement_identity.clone();
    assert!(!added.is_valid(), "nor to the question about it");
    let mut dropped = reconstructed;
    dropped.statement_identity = None;
    assert!(!dropped.is_valid(), "a recorded statement can't be left out either");

    let fields = ["clock", "role", "epoch", "receipt", "other row", "row", "source", "target", "partition"];
    for field in fields {
        let mut changed = wait.clone();
        let (mut original, mut row, mut reference) = (original.clone(), row.clone(), receipt.clone());
        match field {
            "other row" => reference.row_ordinal += 1,
            "row" => row.wait.as_mut().unwrap().elapsed_ms = Some(culprit_model::Counter::new(2)),
            "source" => original.source = "another-reader".into(),
            "target" => {
                let mssql = culprit_portable_roster::engine_ids::MSSQL;
                let other =
                    culprit_model::identity::DatabaseIdentity::server(mssql, "other", "fixture.invalid", 1433, None);
                original.target = other.into();
            }
            "partition" => {
                let epoch = Some("another-instance".into());
                original.partition = SourcePartition::InstanceLocal { member: None, epoch };
            }
            "clock" => changed.participant.original_observed_at = snapshot.observed_from.clone(),
            "role" => changed.participant.database_writable = None,
            "epoch" => changed.participant.epoch = "different-epoch".into(),
            _ => {
                reference.source_scope_id = digest(b"different scope");
                changed.participant.parent = reference.clone();
                assert!(ActivityRequestFocus::from_original(&original, &row, &reference).is_err());
            }
        }
        assert!(changed.is_valid(), "{field}");
        assert!(!changed.participant.matches_parent(&original, &row, &reference), "{field}");
        assert!(!changed.matches_parent(&original, &row, &reference), "{field}");
    }
}

/// The row is complete except for one part, so the reason can only come from that part.
fn refused(change: impl FnOnce(&mut CollectionDescription, &mut ActivityObservation)) -> Option<MissingIdentity> {
    use crate::telemetry::activity_frame::tests::{references, source};
    use culprit_protocol::activity::ActivityFocusSource;

    let mut original = source(1);
    original.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("sample-namespace"),
            native: NativeIdentity::new("sample-instance"),
        }),
        epoch: original.observation.activity().unwrap().epoch.clone(),
    };
    let mut row = focus().participant.original;
    let mut receipt = references(&original, std::slice::from_ref(&row)).remove(0);
    change(&mut original, &mut row);
    assert!(original.observation.activity().unwrap().is_valid(), "no server sends this snapshot");
    // Some of these rows can't be exported on their own. The plan has to name the part all the same.
    receipt.source_scope_id = original.original_activity().unwrap().scope_id;
    ActivityRequestFocus::from_original(&original, &row, &receipt).unwrap().err()
}

/// SQL Server tells a login without server rights which member answered, but not when that member started or
/// whether the login saw every request.
fn hide_start_time(source: &mut CollectionDescription) {
    let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!() };
    *epoch = None;
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.epoch = None;
    snapshot.coverage = StateSourceCoverage::observed(source.source.clone(), snapshot.observations, false);
}

#[test]
fn a_complete_original_is_not_refused() {
    assert_eq!(refused(|_, _| ()), None);
}

#[test]
fn an_unseen_server_start_time_is_named() {
    assert_eq!(refused(|source, _| hide_start_time(source)), Some(MissingIdentity::Epoch));
}

#[test]
fn a_session_without_an_established_login_time_is_named_as_the_session() {
    let unborn = |row: &mut ActivityObservation| row.key.session.generation = "1900-01-01T00:00:00.0000000".into();
    assert_eq!(refused(|_, row| unborn(row)), Some(MissingIdentity::Session));
}

#[test]
fn a_request_of_an_unproven_database_is_named_as_the_database() {
    for scope in [
        ActivityScopeBasis::TransactionDatabase,
        ActivityScopeBasis::BlockingReference,
        ActivityScopeBasis::OtherDatabase,
        ActivityScopeBasis::InstanceMember,
    ] {
        assert_eq!(refused(|_, row| row.scope = scope), Some(MissingIdentity::Database), "{scope:?}");
    }
    assert_eq!(refused(|_, row| row.scope = ActivityScopeBasis::SessionDatabase), None);
}

#[test]
fn only_sql_server_keeps_the_identity_of_a_request_between_two_statements() {
    let forget = |row: &mut ActivityObservation| row.statement_identity = None;
    assert_eq!(refused(|_, row| forget(row)), None);
    let without_request = |row: &mut ActivityObservation| {
        forget(row);
        row.key.request = None;
        row.request_counters = None;
    };
    assert_eq!(refused(|_, row| without_request(row)), Some(MissingIdentity::Statement));
    let on_postgres = |source: &mut CollectionDescription, row: &mut ActivityObservation| {
        let engine = culprit_portable_roster::engine_ids::POSTGRES;
        source.partition = SourcePartition::Target;
        source.target = culprit_model::DatabaseIdentity::server(engine, "sample", "fixture.invalid", 5432, None).into();
        row.key.session.generation = "2020-01-01T00:00:00.000000Z".into();
        forget(row);
    };
    assert_eq!(refused(on_postgres), Some(MissingIdentity::Statement));
}

#[test]
fn the_first_missing_part_is_named_from_the_server_down_to_the_statement() {
    let forget_request = |row: &mut ActivityObservation| {
        row.scope = ActivityScopeBasis::OtherDatabase;
        row.statement_identity = None;
    };
    let everything = |source: &mut CollectionDescription, row: &mut ActivityObservation| {
        hide_start_time(source);
        forget_request(row);
    };
    assert_eq!(refused(everything), Some(MissingIdentity::Epoch));
    assert_eq!(refused(|_, row| forget_request(row)), Some(MissingIdentity::Database));
}

#[test]
fn a_valid_saved_request_with_known_negative_session_context_cannot_become_a_focus() {
    let mut point = focus();
    super::super::activity::tests::native_session_context(
        &mut point.participant.original,
        "Running",
        "2020-01-01T07:00:00.1533333",
    );
    point.participant.parent.native_key = NativeRecordIdentity::Activity(point.participant.original.key.clone());
    assert!(point.is_valid());
    point.participant.original.session_context.as_deref_mut().unwrap().native = None;
    for lifecycle in [SessionLifecycle::PoolResetPrelogin, SessionLifecycle::Connecting, SessionLifecycle::Unknown] {
        point.participant.original.session_context.as_deref_mut().unwrap().lifecycle = lifecycle;
        assert!(point.participant.original.is_valid());
        assert_eq!(point.is_valid(), lifecycle == SessionLifecycle::Unknown);
    }
}

#[test]
fn retained_request_selections_require_parent_authentication_independently_of_diagnostic_question_support() {
    let wait = focus();
    let original = &wait.participant;
    for selection in [
        CollectionSelection::focused_blocking(Box::new(original.clone())),
        CollectionSelection::focused_wait_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            Box::new(wait.clone()),
        ),
        CollectionSelection::focused_request_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
            Box::new(original.clone()),
        ),
        CollectionSelection::focused_request_snapshot(SnapshotDataset::MaintenanceProgress, Box::new(original.clone())),
        CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, Box::new(original.clone())),
        CollectionSelection::focused_request_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
            Box::new(original.clone()),
        ),
        CollectionSelection::shared_request_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
            Box::new(original.clone()),
            original.partition.clone(),
        ),
        CollectionSelection::shared_wait_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            Box::new(wait.clone()),
            original.partition.clone(),
        ),
    ] {
        assert_eq!(selection.focus().unwrap().parent, original.parent);
        assert!(selection.requires_authenticated_parent());
    }
}

/// The question of a poll with one request.
fn only(request: ActivityRequestSelector) -> AskedRequests {
    AskedRequests { named: vec![request], left_out: 0 }
}

#[test]
fn paired_population_and_derived_diagnostics_need_their_capture_parent_without_an_activity_focus() {
    let parent = focus().participant.parent.capture_ref();
    for selection in [
        crate::facts::mssql::page_wait_tasks_selection(
            parent.clone(),
            Box::new(super::super::native_read_context::tests::read_context()),
            only(ActivityRequestSelector {
                key: focus().participant.original.key,
                statement_identity: focus().participant.statement_identity.unwrap(),
            }),
        ),
        CollectionSelection::Diagnostics {
            parent,
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            step_id: digest(b"original-diagnostic-step"),
        },
    ] {
        let request =
            CollectionRequest { subject: CollectionSubject::Database, selection, budget: CollectionBudget::default() };
        request.validate().unwrap();
        assert!(request.selection.focus().is_none());
        assert!(request.selection.requires_authenticated_parent());
    }
}

#[test]
fn ordinary_raw_page_targets_do_not_require_a_retained_parent() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::PageWaitTargets,
        ))),
        budget: CollectionBudget::default(),
    };
    request.validate().unwrap();
    assert!(!request.selection.requires_authenticated_parent());
    assert!(!CollectionSelection::plain_activity().requires_authenticated_parent());
}

#[test]
fn source_declared_session_database_context_does_not_authorize_request_database_questions() {
    let mut point = focus();
    point.participant.original.scope = ActivityScopeBasis::SessionDatabase;
    assert!(point.participant.is_valid());
    assert!(!point.is_valid(), "page questions retain their native request-database requirement");
    let mut original = point.participant;
    original.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-machine"),
            native: NativeIdentity::new("native-member"),
        }),
        epoch: Some(original.epoch.clone()),
    };
    original.original.wait.as_mut().unwrap().class = Some(ActivityWaitClass::ExecutionGrant);
    assert!(original.is_valid());
    assert!(!original.is_request_memory_focus());
    original.original.wait.as_mut().unwrap().class = Some(ActivityWaitClass::CompilationAdmission);
    assert!(!original.is_compilation_admission_focus());
}

fn postgres_page_wait() -> ActivityWaitFocus {
    let owner = culprit_portable_roster::engine_ids::POSTGRES;
    let mut point = focus();
    let original = &mut point.participant;
    original.target =
        culprit_model::identity::DatabaseIdentity::server(owner.clone(), "sample", "fixture.invalid", 5432, None)
            .into();
    original.original.key.session.generation = "2020-01-01T00:00:00.000000Z".into();
    original.parent.native_key = NativeRecordIdentity::Activity(original.original.key.clone());
    point
}

fn qualify_page_request(original: &mut ActivityRequestFocus) {
    original.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: original.target.engine(),
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-machine"),
            native: NativeIdentity::new("native-member"),
        }),
        epoch: Some(original.epoch.clone()),
    };
}

/// The union adds nothing to what is saved, so the fields of the question alone say whose it is.
#[test]
fn a_question_of_one_engine_keeps_its_saved_form_and_its_engine() {
    let question = super::DiagnosticFocus::from(focus());
    let own = Option::<&crate::telemetry::MssqlDiagnosticFocus>::from(match &question {
        super::DiagnosticFocus::Engine(own) => own,
        other => panic!("{other:?}"),
    });
    let saved = serde_json::to_value(&question).unwrap();
    assert_eq!(saved["kind"], "page-wait");
    assert_eq!(saved, serde_json::to_value(own.unwrap()).unwrap());
    assert_eq!(serde_json::from_value::<super::DiagnosticFocus>(saved).unwrap(), question);
    let mssql = culprit_portable_roster::engine_ids::MSSQL;
    culprit_model::OwnerVisitor::walk(&question, &mut |id| *id == mssql).unwrap();
    assert!(culprit_model::OwnerVisitor::walk(&question, &mut |_| false).is_err());
}

#[test]
fn page_and_task_questions_require_an_original_sql_server_request() {
    use super::DiagnosticFocus;
    use crate::telemetry::MssqlDiagnosticFocus;
    use culprit_protocol::NativeReadContext;

    for (mut point, expected) in [(focus(), true), (postgres_page_wait(), false)] {
        let request = &mut point.participant;
        qualify_page_request(request);
        request.database_writable = Some(true);
        assert!(request.is_valid());
        let context = NativeReadContext {
            target: request.target.clone(),
            partition: request.partition.clone(),
            observed_from: request.original_observed_at.clone(),
            observed_until: request.original_observed_at.clone(),
            database_writable: request.database_writable,
        };
        assert!(context.has_qualified_local_owner());
        let tasks = DiagnosticFocus::own(MssqlDiagnosticFocus::PageWaitTasks {
            original_requests: only(ActivityRequestSelector {
                key: request.original.key.clone(),
                statement_identity: request.statement_identity.clone().unwrap(),
            }),
            original_context: Box::new(context),
            focus: Box::new(request.clone()),
        });
        assert!(point.is_valid(), "the observed resource and request are internally consistent");
        let page = DiagnosticFocus::from(point.clone());
        assert_eq!((page.is_valid(), tasks.is_valid()), (expected, expected));

        // The serialized request can be submitted without constructing a DiagnosticFocus.
        let DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::PageWaitTasks {
            focus,
            original_context,
            original_requests,
        })) = &tasks
        else {
            unreachable!()
        };
        let direct = CollectionSelection::focused_wait_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            point,
        );
        let paired = crate::facts::mssql::page_wait_tasks_selection(
            focus.parent.capture_ref(),
            original_context.clone(),
            original_requests.clone(),
        );
        for (question, selection) in [(page, direct), (tasks, paired)] {
            if expected {
                assert_eq!(question.activity_selection().as_ref(), Some(&selection));
            } else {
                assert!(question.activity_selection().is_none());
            }
            let request = CollectionRequest {
                subject: CollectionSubject::Database,
                selection,
                budget: CollectionBudget::default(),
            };
            assert_eq!(request.validate().is_ok(), expected);
        }
    }
}

#[test]
fn page_wait_tasks_require_the_original_activity_owner_and_ordered_native_clock() {
    let mut participant = focus().participant;
    qualify_page_request(&mut participant);
    let at = participant.original_observed_at.clone();
    let original = participant.parent.capture_ref();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: crate::facts::mssql::page_wait_tasks_selection(
            original.clone(),
            Box::new(culprit_protocol::NativeReadContext {
                target: participant.target.clone(),
                partition: participant.partition.clone(),
                observed_from: at.clone(),
                observed_until: at.clone(),
                database_writable: Some(true),
            }),
            only(ActivityRequestSelector {
                key: participant.original.key.clone(),
                statement_identity: participant.statement_identity.clone().unwrap(),
            }),
        ),
        budget: CollectionBudget::default(),
    };
    request.validate().unwrap();
    let receipt = |activity, role, from: &str| CollectionDescription {
        target: participant.target.clone(),
        partition: participant.partition.clone(),
        source: "page-targets".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                observed_from: from.into(),
                observed_until: "2020-01-01T00:00:02Z".into(),
                records: 0,
                sources: vec![StateSourceCoverage::observed("page-targets".into(), 0, false)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                original_activity: activity,
                database_writable: role,
            }),
        ),
    };
    let mut restarted = receipt(Some(original.clone()), Some(true), &at);
    restarted.matches_request(&request).unwrap();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut restarted.partition else { unreachable!() };
    *epoch = Some("restarted".into());
    let mut replaced = original.clone();
    replaced.manifest_sha256 = digest(b"another-original").into();
    for mismatched in [
        restarted,
        receipt(Some(replaced), Some(true), &at),
        receipt(None, Some(true), &at),
        receipt(Some(original.clone()), Some(false), &at),
        receipt(Some(original.clone()), None, &at),
        receipt(Some(original), Some(true), "2019-12-31T23:59:59Z"),
    ] {
        assert!(mismatched.partition_is_consistent());
        assert!(mismatched.matches_request(&request).is_err());
    }
}

#[test]
fn a_valid_foreign_request_cannot_claim_sql_server_focus_results_by_copying_wait_class_or_resource() {
    let mut point = postgres_page_wait();
    let original = &mut point.participant;
    qualify_page_request(original);
    original.original.wait.as_mut().unwrap().class = Some(ActivityWaitClass::ExecutionGrant);
    assert!(original.is_valid());
    assert!(!original.is_request_memory_focus());
    original.original.wait.as_mut().unwrap().class = Some(ActivityWaitClass::CompilationAdmission);
    assert!(original.is_valid());
    assert!(!original.is_compilation_admission_focus());
    original.original.wait.as_mut().unwrap().class = None;
    assert!(point.is_valid());
    let result = ActivityWaitFocusResult {
        focus: point,
        observed_from: "2020-01-01T00:00:01Z".into(),
        observed_until: "2020-01-01T00:00:02Z".into(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::SameStatement,
        wait: PageWaitRelation::OriginalObserved,
        waiters: None,
    };
    assert!(!result.is_valid());
    assert!(!result.permits_page_lookup());
}

#[test]
fn compiler_capture_namespaces_bind_the_exact_original_question_and_ignore_followup_read_clocks() {
    let mut original = focus().participant;
    original.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-machine"),
            native: NativeIdentity::new("native-member"),
        }),
        epoch: Some(original.epoch.clone()),
    };
    original.original.wait.as_mut().unwrap().class = Some(ActivityWaitClass::CompilationAdmission);
    let mut source = CollectionDescription {
        target: original.target.clone(),
        partition: original.partition.clone(),
        source: culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
                observed_from: "2020-01-01T00:00:01Z".into(),
                observed_until: "2020-01-01T00:00:02Z".into(),
                records: 0,
                sources: vec![StateSourceCoverage::collected(
                    culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id.into(),
                    0,
                )],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope {
                result: Box::new(ActivityCompilationAdmissionFocusResult {
                    focus: original,
                    observed_from: "2020-01-01T00:00:01Z".into(),
                    observed_until: "2020-01-01T00:00:02Z".into(),
                    source: FocusSourceState::Matched,
                    membership: CompilationAdmissionMembership::NotObserved,
                    gateways: 0,
                    waiters: None,
                }),
            }),
        ),
    };
    let scope = source.captured_range().unwrap().scope_id;
    let record = source.scoped_id("native-observation", &"native-row").unwrap();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope { result })),
    } = &mut source.observation
    else {
        unreachable!()
    };
    snapshot.observed_until = "2020-01-01T00:00:03Z".into();
    result.observed_until = snapshot.observed_until.clone();
    assert_eq!(source.captured_range().unwrap().scope_id, scope);
    assert_eq!(source.scoped_id("native-observation", &"native-row").unwrap(), record);
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope {
                result, ..
            })),
        ..
    } = &mut source.observation
    else {
        unreachable!()
    };
    let parent = result.focus.parent.clone();
    result.focus.parent.manifest_sha256 = digest(b"another original capture").into();
    assert_ne!(result.focus.parent, parent, "the original itself still counts");
    assert!(result.is_valid());
    result.focus.parent.row_ordinal += 1;
    assert_ne!(source.captured_range().unwrap().scope_id, scope);
    assert_ne!(source.scoped_id("native-observation", &"native-row").unwrap(), record);
}

#[test]
fn a_shared_followup_keeps_the_database_parent_and_verifies_a_distinct_native_resource_epoch() {
    let resource = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-machine"),
        native: NativeIdentity::new("native-member"),
    };
    let mut original = focus();
    original.participant.partition = SourcePartition::InstanceLocal {
        member: Some(resource.clone()),
        epoch: Some(original.participant.epoch.clone()),
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Shared { resource: resource.clone() },
        selection: CollectionSelection::shared_wait_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            Box::new(original.clone()),
            SourcePartition::InstanceLocal {
                member: Some(resource.clone()),
                epoch: Some("native-shared-process-epoch".into()),
            },
        ),
        budget: CollectionBudget::default(),
    };
    request.validate().unwrap();
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
        observed_from: "2020-01-01T00:00:01Z".into(),
        observed_until: "2020-01-01T00:00:02Z".into(),
        records: 0,
        sources: vec![StateSourceCoverage::observed("page-targets".into(), 0, false)],
    };
    let mut source = CollectionDescription {
        target: CollectionTarget::Shared(resource),
        partition: SourcePartition::InstanceLocal {
            member: match &request.subject {
                CollectionSubject::Shared { resource } => Some(resource.clone()),
                _ => unreachable!(),
            },
            epoch: Some("native-shared-process-epoch".into()),
        },
        source: "page-targets".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            snapshot.clone(),
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope {
                result: Box::new(ActivityWaitFocusResult {
                    focus: original.clone(),
                    observed_from: snapshot.observed_from.clone(),
                    observed_until: snapshot.observed_until.clone(),
                    source: FocusSourceState::Matched,
                    request: PageWaitRequestState::Missing,
                    wait: PageWaitRelation::Unqualified,
                    waiters: None,
                }),
            }),
        ),
    };
    assert!(source.matches_request(&request).is_ok());
    assert!(original.participant.target.database().is_some(), "the original waiter stays in its application database");
    let mut wrong_subject = request.clone();
    let CollectionSubject::Shared { resource } = &mut wrong_subject.subject else { panic!() };
    resource.native.id = "another-native-member".into();
    assert!(wrong_subject.validate().is_err());
    assert!(source.matches_request(&wrong_subject).is_err());
    source.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    assert!(!original.matches_capture_scope(&source));
    assert!(source.matches_request(&request).is_err());
}

#[test]
fn focus_identity_binds_original_receipt_and_client_without_a_warehouse_range_requirement() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let first = focus();
    let key = first.key().unwrap();
    for field in ["ordinal", "manifest", "source", "epoch", "clock", "sql"] {
        let mut changed = first.clone();
        match field {
            "ordinal" => changed.participant.parent.row_ordinal += 1,
            "manifest" => changed.participant.parent.manifest_sha256 = digest(b"another manifest").into(),
            "source" => changed.participant.source = "another native source".into(),
            "epoch" => changed.participant.epoch = "another source incarnation".into(),
            "clock" => changed.participant.original_observed_at = "2020-01-01T00:00:01Z".into(),
            _ => {
                changed.participant.original.statement = culprit_model::plan::DefinitionPayload::sql_with_grammar(
                    "SELECT 1",
                    crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
                )
            }
        }
        assert!(changed.is_valid(), "structural validity cannot authenticate modified {field}");
        assert_ne!(changed, first, "exact parent resolution must bind {field}");
        // A reader sees the key, so it can't cover the digest of an original, which has hidden values.
        assert_eq!(changed.key().unwrap() == key, field == "manifest", "{field}");
    }
}

#[test]
fn source_mismatch_or_disappeared_wait_never_authorizes_page_lookup() {
    let mut result = ActivityWaitFocusResult {
        focus: focus(),
        observed_from: "2020-01-01T00:00:01Z".into(),
        observed_until: "2020-01-01T00:00:02Z".into(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::SameStatement,
        wait: PageWaitRelation::OriginalObserved,
        waiters: None,
    };
    assert!(result.permits_page_lookup());
    for wait in [PageWaitRelation::NoLongerObserved, PageWaitRelation::Different, PageWaitRelation::Unqualified] {
        result.wait = wait;
        assert!(result.is_valid());
        assert!(!result.permits_page_lookup());
    }
    for source in [FocusSourceState::Changed, FocusSourceState::Unverified] {
        result.source = source;
        result.request = PageWaitRequestState::Unverified;
        result.wait = PageWaitRelation::Unqualified;
        assert!(result.is_valid());
        assert!(!result.permits_page_lookup());
        result.request = PageWaitRequestState::SameStatement;
        assert!(!result.is_valid());
    }
}

#[test]
fn later_lookup_bounds_cannot_move_the_original_native_observation_forward() {
    let mut result = ActivityWaitFocusResult {
        focus: focus(),
        observed_from: "2019-12-31T23:59:59Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::Missing,
        wait: PageWaitRelation::Unqualified,
        waiters: None,
    };
    assert!(!result.is_valid());
    result.observed_from = "2020-01-01T00:00:00Z".into();
    assert!(result.is_valid());
    assert_eq!(result.focus.participant().original_observed_at, "2020-01-01T00:00:00Z");
    result.observed_until = "2019-12-31T23:59:59Z".into();
    assert!(!result.is_valid());
}

#[test]
fn coordinator_focus_cannot_accept_a_parallel_task_with_the_same_request_and_page() {
    let mut focus = focus();
    focus.resource.native =
        focus.resource.native.clone().qualified("source", "sys.dm_os_waiting_tasks.resource_description");
    focus.participant_mut().original.wait.as_mut().unwrap().identified_resources = vec![focus.resource.clone()];
    let result = ActivityWaitFocusResult {
        focus,
        observed_from: "2020-01-01T00:00:01Z".into(),
        observed_until: "2020-01-01T00:00:02Z".into(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::SameStatement,
        wait: PageWaitRelation::OriginalObserved,
        waiters: None,
    };
    let mut page = PageWaitObservation {
        source: "focused-page-fixture".into(),
        observed_from: result.observed_from.clone(),
        observed_until: result.observed_until.clone(),
        request: result.focus.participant().original.clone(),
        task_wait: None,
        before_check: None,
        after_check: None,
        statement_identity: None,
        plan_identity: None,
        resource: result.focus.resource.clone(),
        observed_address: None,
        resolution: PageWaitResolution::UnverifiedSource,
        target: None,
        index_operations: None,
        read_once: None,
    };
    assert!(page.is_valid());
    assert!(result.accepts_observation(&page));
    page.task_wait = Some(MssqlPageTaskWait {
        observed_at: page.observed_from.clone(),
        session_id: page.request.key.session.id.parse().unwrap(),
        request_id: page.request.key.request.as_ref().unwrap().id.parse().unwrap(),
        execution_context_id: 1,
        task_address: "0000000000000001".into(),
        wait_type: "PAGELATCH_EX".into(),
        wait_duration_ms: Some(culprit_model::Counter::new(1_000)),
        resource: page.resource.clone(),
        resource_address: None,
        blocking_task_address: None,
        blocking_session_id: Some(-5),
        blocking_execution_context_id: None,
    });
    assert!(page.is_valid(), "a structurally valid task still belongs to a different evidence population");
    assert!(!result.accepts_observation(&page));
}

#[test]
fn sql_server_follow_ups_keep_the_request_they_started_from() {
    use crate::facts::{EngineFact, MssqlFact};
    use crate::telemetry::ActivityRequestMemoryFocusResult;
    use crate::telemetry::{PageWaitWriterFocus, TelemetryCollection};
    use culprit_mssql_portable::reports::focus::RequestMemoryMembership;
    use culprit_protocol::{
        collection_selection::SelectionTarget,
        own_focus::BuildsOn,
        source_observation::{ScopeProof, SnapshotProof},
    };

    let mut wait = focus();
    wait.participant.database_writable = Some(false);
    let request = wait.participant.clone();
    let memory = EngineFact::Mssql(MssqlFact::FocusedRequestMemoryScope {
        result: Box::new(ActivityRequestMemoryFocusResult {
            focus: request.clone(),
            observed_from: request.original_observed_at.clone(),
            observed_until: request.original_observed_at.clone(),
            source: FocusSourceState::Matched,
            membership: RequestMemoryMembership::NotObserved,
            subject: None,
            resource: None,
            peers: 0,
            others: None,
        }),
    });
    assert_eq!(memory.scope_activity_focus(), Some(&request));
    assert_eq!(memory.investigation_database_writable(false), Some(Some(false)));
    let mislabelled = StateSnapshotDescription {
        dataset: SnapshotDataset::Settings,
        observed_from: request.original_observed_at.clone(),
        observed_until: request.original_observed_at.clone(),
        records: 0,
        sources: vec![],
    };
    assert_eq!(
        memory.snapshot_collection(&mislabelled),
        TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::CurrentRequestMemory
        ))),
        "the scope names the read, not the label"
    );

    let page: PageWaitObservation =
        culprit_mssql::test_support::page_waits::waiting("42", WaitResourceKind::MemoryPage);
    let writers = EngineFact::Mssql(MssqlFact::PageWaitWritersSelection(Box::new(PageWaitWriterFocus {
        waiter: wait.clone(),
        page: request.parent.clone(),
        address: page.observed_address.unwrap(),
        target: page.target.unwrap(),
        candidates: vec![],
    })));
    assert_eq!(writers.selection_activity_focus(), Some(&request));
    let from = writers.built_from().unwrap();
    assert_eq!((from.poll, from.selection.later_row()), (request.parent.capture_ref(), Some(&request.parent)));
    assert!(memory.built_from().is_none(), "its request is the only row that it goes back to");
}
