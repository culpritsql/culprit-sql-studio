use super::{Finding, redact_finding_in};
use crate::SnapshotDraft;
use crate::telemetry::NativeDataset;
use crate::{PlanVariant, source_id, telemetry::*};
use culprit_model::Counter;
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{DefinitionPayload, PayloadUnavailable, REDACTION_VERSION},
    time::SourceContinuity,
    workload::{
        StatementOrigin,
        family::{FamilyBasis, FamilyMember, RecordedPeriod, RecordedWork, StatementFamily, StatementId},
        share::RankedStatements,
    },
};
use culprit_model::{identity::DatabaseIdentity, time::ResetMarker};
use culprit_mssql::{
    plan_cache::{grants::StatementGrantStatistics, runtime::CachedStatementContext},
    request_work::memory::{ExecutionGrantQueue, ExecutionGrantState, RequestGrantAssociation},
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
use culprit_mssql_portable::reports::statements::{CachedStatementIdentity, StatementGrantReference};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

fn private_context(snapshot: &SnapshotDraft) -> NativeReadContext {
    let mut database = DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        &snapshot.server.database,
        "NEW-PRIVATE-host.example",
        15433,
        Some("NEW-PRIVATE-instance".into()),
    );
    database.incarnation = Some("NEW-PRIVATE-database-incarnation".into());
    NativeReadContext {
        target: CollectionTarget::Database(database),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("NEW-PRIVATE-namespace")
                    .qualified("source", "/NEW-PRIVATE/namespace/path"),
                native: NativeIdentity::new("NEW-PRIVATE-member").qualified("endpoint", "NEW-PRIVATE-compute.example"),
            }),
            epoch: Some("/NEW-PRIVATE/process/epoch".into()),
        },
        observed_from: "2026-11-01T06:00:00Z".into(),
        observed_until: "2026-11-01T06:00:01Z".into(),
        database_writable: Some(false),
    }
}

fn original_grant() -> StatementGrantStatistics {
    let text = "SELECT value FROM dbo.input WHERE token=N'NEW-PRIVATE-statement-value'".to_string();
    StatementGrantStatistics {
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: "0x0102".into(),
                sql_handle: "0x0304".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2026-11-01T04:00:00.003".into(),
                plan_generation: "1".into(),
            },
            database_id: 7,
            query_hash: Some("0x0123456789ABCDEF".into()),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: Some(Counter::new(text.encode_utf16().count() as u64 * 2)),
            source_text_complete: true,
        },
        statement: DefinitionPayload::Available {
            sha256: culprit_model::Digest::sha256(text.as_bytes()),
            text,
            redaction_version: REDACTION_VERSION,
            recompile_on_execution: None,
            is_cut: false,
        },
        available_columns: vec!["execution_count".into(), "total_grant_kb".into(), "total_used_grant_kb".into()],
        executions: Some(Counter::new(40)),
        last_execution_without_offset: Some("2026-11-01T05:59:59.997".into()),
        total_grant_kibibytes: Some(Counter::new(9_007_199_254_740_993)),
        total_used_kibibytes: Some(Counter::new(1_638_400)),
        last_grant_kibibytes: None,
        last_used_kibibytes: None,
        min_grant_kibibytes: None,
        min_used_kibibytes: None,
        max_grant_kibibytes: None,
        max_used_kibibytes: None,
        reset: ResetMarker::Unknown,
    }
}

fn grant_read(context: &NativeReadContext) -> StatementGrantSnapshot {
    let first = original_grant();
    let mut unavailable = first.clone();
    unavailable.context.identity.plan_generation = "2".into();
    unavailable.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    StatementGrantSnapshot {
        capture: CaptureIdentity {
            observation_id: "NEW-PRIVATE-capture".into(),
            revision: Some(CaptureRevision {
                outbox_id: "/NEW-PRIVATE/outbox".into(),
                owner_epoch: "NEW-PRIVATE-owner".into(),
                sequence: "2".into(),
            }),
        },
        description: CollectionDescription {
            target: context.target.clone(),
            partition: context.partition.clone(),
            source: culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants)),
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 2,
                sources: vec![StateSourceCoverage::observed(
                    culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id.into(),
                    2,
                    false,
                )],
            }),
        },
        observations: vec![first, unavailable],
    }
}

fn current_grant(context: &NativeReadContext) -> RequestMemorySnapshot {
    let source = source_id::CURRENT_REQUEST_MEMORY;
    RequestMemorySnapshot {
        context: context.clone(),
        source: source.into(),
        observed_at: "2026-11-01T06:00:00.500Z".into(),
        observations: vec![ExecutionGrantObservation {
            source: source.into(),
            identity: NativeIdentity::new("reservation-1"),
            observed_at: "2026-11-01T06:00:00.500Z".into(),
            state: ExecutionGrantState::Granted,
            request_association: RequestGrantAssociation::InsufficientEvidence,
            statement_relationship: GrantStatementRelationship::Unresolved,
            request: None,
            scope: None,
            requested_without_offset: "2026-11-01T04:00:00.001".into(),
            granted_without_offset: Some("2026-11-01T04:00:00.002".into()),
            requested_kibibytes: Some(Counter::new(4096)),
            required_kibibytes: Some(Counter::new(1024)),
            granted_kibibytes: Some(Counter::new(4096)),
            used_kibibytes: Some(Counter::new(1024)),
            maximum_used_kibibytes: Some(Counter::new(2048)),
            ideal_kibibytes: None,
            wait_ms: Some(Counter::new(0)),
            timeout_seconds: None,
            degree_of_parallelism: None,
            reserved_workers: None,
            used_workers: None,
            maximum_used_workers: None,
            resource: None,
            resource_observation: None,
            workload_group: None,
            workload_group_tempdb: None,
            queue: ExecutionGrantQueue::default(),
            native_properties: Default::default(),
            available_columns: vec!["granted_memory_kb".into(), "used_memory_kb".into()],
            native_null_columns: vec![],
        }],
    }
}

#[test]
fn new_native_lookup_references_and_private_read_contexts_cannot_escape_in_shared_snapshots() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let context = private_context(&snapshot);
    assert!(context.is_valid());
    let read = grant_read(&context);
    let requests = current_grant(&context);
    assert!(read.is_valid() && requests.is_valid());
    let native_query = NativeQueryIdentity {
        query_id: "NEW-PRIVATE-query".into(),
        qualifiers: [("context".into(), "/NEW-PRIVATE/query/path".into())].into(),
    };
    let native_plan = NativePlanIdentity {
        plan_id: "NEW-PRIVATE-plan".into(),
        query: native_query.clone(),
        qualifiers: [("owner".into(), "NEW-PRIVATE-plan-host".into())].into(),
    };
    let query = snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|query| query.plan.is_some()).unwrap();
    let query_id = query.id.clone();
    query.native_identity = Some(native_query);
    query.native_plan_identity = Some(native_plan.clone());
    let hour = RecordedPeriod {
        intervals: 1,
        interval: culprit_model::TelemetryInterval {
            native_id: "71".into(),
            from: "2026-11-01T04:00:00Z".into(),
            until: "2026-11-01T05:00:00Z".into(),
        },
        work: RecordedWork::nothing(),
    };
    let ranked = StatementFamily {
        basis: FamilyBasis::QueryHashOnly,
        id: StatementId::HashOnly { hash: "F1".into(), schema: None },
        text_digest: None,
        differs_in: Default::default(),
        also_in_callers: false,
        members: vec![FamilyMember {
            query: query.native_identity.clone().unwrap(),
            object: None,
            plans: vec![native_plan.clone()],
            periods: vec![hour.clone()],
        }],
        omitted: None,
    };
    let contributors = RankedStatements {
        whole: vec![hour],
        statements: vec![ranked],
        omitted: None,
        compared: vec![],
        call_patterns: vec![],
        followed: vec![],
        contended: None,
        growing: None,
    };
    assert!(contributors.is_valid());
    query.plans.push(PlanVariant {
        native_identity: Some(native_plan),
        id: "variant".into(),
        executions: 40.0,
        total_time_ms: 4000.0,
        mean_time_ms: 100.0,
        first_seen: None,
        last_seen: None,
        is_forced: None,
        min_time_ms: None,
        max_time_ms: None,
        stddev_time_ms: None,
        compiled: None,
        cpu_time_ms: Some(2000.0),
        logical_reads: Some(400.0),
        page_server_reads: None,
    });
    let plan = query.plan.as_mut().unwrap();
    plan.facts_mut().elapsed_ms = Some(123.0);
    plan.facts_mut().memory_granted_kb = Some(4096.0);
    plan.facts_mut().memory_max_used_kb = Some(1024.0);
    query.plan_history = Some(crate::PlanHistory {
        source: culprit_model::LocalizedText::engine("native-cache"),
        kind: culprit_model::workload::PlanHistoryKind::Cache,
        note: culprit_model::LocalizedText::engine("native cache counters"),
        captured_plan_id: Some("variant".into()),
        captured_plan: Some(plan.clone()),
    });
    let pressure = snapshot.pressure.get_or_insert_default();
    pressure.native.grants = vec![read.clone()];
    culprit_mssql::facts::scan::set_request_memory(&mut snapshot, Some(requests.clone())).unwrap();
    snapshot.workload.as_mut().unwrap().contributors = Some(contributors);
    assert!(
        serde_json::to_string(&snapshot).unwrap().contains("NEW-PRIVATE"),
        "the fixture must exercise the new leak surfaces"
    );

    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let serialized = serde_json::to_value(&shared).unwrap();
    assert!(!serialized.to_string().contains("NEW-PRIVATE-statement-value"));
    assert!(serialized["workload"].get("contributors").is_none());
    let query = shared.queries().iter().find(|query| query.id == query_id).unwrap();
    assert!(query.native_identity.is_none() && query.native_plan_identity.is_none());
    assert!(query.plans.iter().all(|plan| plan.native_identity.is_none()));
    for plan in [query.plan.as_ref().unwrap(), query.plan_history.as_ref().unwrap().captured_plan.as_ref().unwrap()] {
        assert!(serde_json::to_value(plan.facts()).unwrap().get("retained").is_none());
        assert_eq!(plan.facts.elapsed_ms, Some(123.0));
        assert_eq!(plan.facts.memory_granted_kb, Some(4096.0));
        assert_eq!(plan.facts.memory_max_used_kb, Some(1024.0));
    }
    let pressure = shared.pressure.as_ref().unwrap();
    let shared_read = &pressure.native.grants[0];
    assert!(shared_read.is_valid());
    assert_eq!(shared_read.capture, read.capture);
    assert_eq!(shared_read.observations[0].context, read.observations[0].context);
    assert_eq!(shared_read.observations[0].total_grant_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(shared_read.observations[1].statement, read.observations[1].statement);
    assert!(shared_read.observations[0].statement.is_valid());
    let shared_requests = culprit_mssql::facts::scan::request_memory(&shared).unwrap();
    assert!(shared_requests.is_valid());
    assert_eq!(shared_requests.observations, requests.observations);
    assert_eq!(shared_requests.context.target, shared_read.description.target);
    assert_eq!(shared_requests.context.partition, shared_read.description.partition);
    assert_eq!(shared_requests.context.database_writable, Some(false));
    assert_eq!(
        serialized,
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap()
    );
}

#[test]
fn sharing_keeps_unknown_source_owners_unknown_and_retains_their_independent_positive_measurements() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut context = private_context(&snapshot);
    context.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    let read = grant_read(&context);
    let requests = current_grant(&context);
    assert!(read.is_valid() && requests.is_valid());
    let pressure = snapshot.pressure.get_or_insert_default();
    pressure.native.grants = vec![read.clone()];
    culprit_mssql::facts::scan::set_request_memory(&mut snapshot, Some(requests)).unwrap();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let pressure = shared.pressure.as_ref().unwrap();
    assert!(matches!(
        pressure.native.grants[0].description.partition,
        SourcePartition::InstanceLocal { member: None, epoch: None }
    ));
    assert_eq!(
        pressure.native.grants[0].observations[0].total_used_kibibytes,
        read.observations[0].total_used_kibibytes
    );
    let current = culprit_mssql::facts::scan::request_memory(&shared).unwrap();
    assert!(!current.context.has_qualified_local_owner());
    assert_eq!(current.observations[0].granted_kibibytes, Some(Counter::new(4096)));
    assert_eq!(current.observations[0].scope, None);
    assert!(pressure.native.grants[0].is_valid() && current.is_valid());
}

#[test]
fn a_finding_on_its_own_keeps_the_reference_to_its_grant_and_no_password() {
    let fixture_roster = culprit_portable_roster::builtin_roster();
    let snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let read = grant_read(&private_context(&snapshot));
    let report: serde_json::Value =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.report.json")).unwrap();
    let mut finding: Finding = serde_json::from_value(report["findings"][0].clone()).unwrap();
    finding.facts.statement_grant = Some(StatementGrantReference {
        snapshot_key: read.key().unwrap(),
        observation_key: read.observations[0].context.identity.key().unwrap(),
        capture: read.capture.clone(),
        identity: read.observations[0].context.identity.clone(),
    });
    let reference = finding.facts.statement_grant.clone();
    let revision = finding.facts.statement_grant.as_mut().unwrap().capture.revision.as_mut().unwrap();
    revision.outbox_id = "/NEW-PRIVATE/outbox?password=hunter2".into();
    let shared = crate::redact::redact_finding_for_profile(
        &finding,
        crate::test_support::engine(&fixture_roster, &culprit_portable_roster::engine_ids::MSSQL).spec(),
    )
    .unwrap();
    let mut kept = shared.facts.statement_grant.clone().unwrap();
    let outbox = &mut kept.capture.revision.as_mut().unwrap().outbox_id;
    assert!(outbox.starts_with("/NEW-PRIVATE/outbox") && !outbox.contains("hunter2"), "{outbox}");
    *outbox = "/NEW-PRIVATE/outbox".into();
    assert_eq!(Some(kept), reference);
    assert_eq!(shared.metrics.len(), finding.metrics.len());

    let snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/sqlite-demo.json")).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let error = redact_finding_in(&finding, &checked).unwrap_err();
    assert_eq!(
        serde_json::to_value(&error).unwrap(),
        serde_json::to_value(roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err()).unwrap(),
    );
    assert!(!serde_json::to_string(&error).unwrap().to_ascii_lowercase().contains("new-private"));
}

#[test]
fn a_shared_session_names_its_database_and_its_client() {
    let mut original = crate::telemetry::activity_frame::tests::idle_connection();
    let database = "private-session-database";
    original.database = Some(database.into());
    let session = original.session_context.as_deref_mut().unwrap();
    session.client_library = Some("private-client-library".into());
    session.client_process_id = Some("182731".into());
    let Some(SessionNativeContext::Mssql(native)) = session.native.as_deref_mut() else { panic!() };
    native.session_database_id = Some("7".into());
    native.session_database_name = Some(database.into());
    assert!(original.is_valid());

    let mut shared = original.clone();
    shared.hide_context_for_sharing();
    assert_eq!(shared, original);
}

/// Two rows of one table look the same to whoever may not see values, and a request still waits for something.
#[test]
fn a_shared_session_waits_for_a_row_whose_hash_nobody_sees() {
    use culprit_model::{
        NativeIdentity,
        wait_resources::{ObservedWaitResource, VALUE_HASH, WaitResourceKind},
    };

    let row = |hash: &str| ObservedWaitResource {
        kind: WaitResourceKind::DataLock,
        native: NativeIdentity::new("KEY: 5:72057594043432960").qualified(VALUE_HASH, hash),
    };
    let mut shared = crate::telemetry::activity_frame::tests::idle_connection();
    shared.wait = Some(culprit_protocol::activity::ActivityWait {
        class: None,
        identified_resources: vec![row("8194443284a0"), row("61a06abd401c")],
        native_type: Some("LCK_M_U".into()),
        elapsed_ms: None,
        owners: vec![],
        resources: None,
    });
    shared.hide_context_for_sharing();
    let [resource] = shared.wait.unwrap().identified_resources.try_into().unwrap();
    assert_eq!(resource.native, NativeIdentity::new("KEY: 5:72057594043432960"));
}

#[test]
fn report_admission_keeps_the_owner_of_a_genuine_statement_grant_reference() {
    let sqlite_only = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let mut report: crate::Report =
        serde_json::from_str(include_str!("../../../../../fixtures/sqlite-demo.report.json")).unwrap();
    assert!(crate::ResolvedReport::resolve(&report, &sqlite_only).is_ok());

    let sql_server: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let read = grant_read(&private_context(&sql_server));
    let identity = read.observations[0].context.identity.clone();
    report.findings[0].facts.statement_grant = Some(StatementGrantReference {
        snapshot_key: read.key().unwrap(),
        observation_key: identity.key().unwrap(),
        capture: read.capture.clone(),
        identity,
    });

    assert_eq!(
        crate::ResolvedReport::resolve(&report, &sqlite_only).err(),
        sqlite_only.resolve(&culprit_portable_roster::engine_ids::MSSQL).err()
    );
    assert!(crate::ResolvedReport::resolve(&report, &culprit_portable_roster::builtin_roster()).is_ok());
}

#[test]
fn f67_grant_and_current_plan_do_not_prove_the_owner_of_finding_text() {
    let (snapshot, mut finding) = super::finding_with_current_plan();
    let read = grant_read(&private_context(&snapshot));
    finding.facts.statement_grant = Some(StatementGrantReference {
        snapshot_key: read.key().unwrap(),
        observation_key: read.observations[0].context.identity.key().unwrap(),
        capture: read.capture.clone(),
        identity: read.observations[0].context.identity.clone(),
    });
    finding.summary = "Observed `SELECT $body$foreign-finding-marker$body$` during sampling.".into();
    let roster = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
    ])
    .unwrap();
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_finding_in(&finding, &checked).unwrap();
    assert_eq!(shared.summary, "…");
    assert_eq!(shared.facts.statement_grant, finding.facts.statement_grant);
}
