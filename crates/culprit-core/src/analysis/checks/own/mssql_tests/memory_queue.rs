use crate::analysis::checks::{own_check, test_own_run};
use crate::telemetry::{ActivityWait, ExecutionGrantObservation, RequestMemorySnapshot};
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_model::Counter;
use culprit_model::finding::Actionability;
use culprit_model::identity::NativeIdentity;
use culprit_model::plan_leaves::Severity;
use culprit_model::t;
use culprit_model::{
    check_evidence::CheckStatus,
    coverage::{SourceOutcome, SourceState},
    resources::{OpenTransaction, TransactionActivity},
};
use culprit_mssql::memory_queue;
use culprit_mssql::request_work::memory::{ExecutionGrantState, RequestGrantAssociation};
use culprit_mssql::test_support::request_memory::{associated, context, observation};
use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
use culprit_protocol::{CollectionTarget, SourcePartition};
use serde_json::json;

fn grant(id: &str, state: ExecutionGrantState) -> ExecutionGrantObservation {
    let mut row: ExecutionGrantObservation = observation(id, state);
    associated(&mut row);
    row.resource = Some(NativeIdentity::new("pool-2").qualified("resource_semaphore_id", "0"));
    if state == ExecutionGrantState::Waiting {
        row.granted_kibibytes = None;
        row.used_kibibytes = None;
    }
    let request = row.request.as_mut().unwrap();
    request.statement = {
        let engine_id = culprit_portable_roster::engine_ids::MSSQL;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        culprit_model::plan::DefinitionPayload::sql_with_grammar(
            if state == ExecutionGrantState::Waiting {
                "SELECT waiting_marker FROM dbo.orders"
            } else {
                "SELECT output_marker FROM dbo.large_rows"
            },
            owner.grammar(),
        )
    };
    if state == ExecutionGrantState::Granted {
        request.wait = Some(ActivityWait {
            native_type: Some("ASYNC_NETWORK_IO".into()),
            elapsed_ms: Some(Counter::new(3000)),
            class: None,
            owners: vec![],
            identified_resources: vec![],
            resources: None,
        });
    }
    assert!(row.is_valid());
    row
}
fn snapshot(rows: Vec<ExecutionGrantObservation>) -> Snapshot {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let context = context();
    snapshot.server.database = "db".into();
    snapshot.identity = context.target.database().cloned();
    snapshot.workload = None;
    snapshot.waits.clear();
    let pressure = snapshot.pressure.get_or_insert_default();
    pressure.signals.clear();
    let read = RequestMemorySnapshot {
        source: "current request memory".into(),
        observed_at: context.observed_from.clone(),
        context,
        observations: rows,
    };
    culprit_mssql::facts::scan::set_request_memory(&mut snapshot, Some(read)).unwrap();
    snapshot.sources.retain(|source| source.source != "current request memory");
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse("current request memory").expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    });
    snapshot
}
fn partial_snapshot(rows: Vec<ExecutionGrantObservation>) -> Snapshot {
    let mut snapshot = snapshot(rows);
    snapshot.sources.last_mut().unwrap().state = SourceState::Partial;
    snapshot
}
fn unassociated(mut row: ExecutionGrantObservation) -> ExecutionGrantObservation {
    row.request = None;
    row.scope = None;
    row.request_association = RequestGrantAssociation::MissingRequest;
    row.statement_relationship = GrantStatementRelationship::Unresolved;
    assert!(row.is_valid());
    row
}
fn captured(snapshot: &mut Snapshot) -> &mut RequestMemorySnapshot {
    culprit_mssql::facts::scan::request_memory_mut(snapshot).unwrap()
}
fn finding_at_point(snapshot: &Snapshot) -> Option<Finding> {
    test_own_run(&memory_queue::DECLARATION, snapshot)
        .into_iter()
        .find(|finding| finding.id.as_str().contains(":recorded:"))
}
fn observed_text(finding: &Finding) -> String {
    serde_json::to_string(&finding.metrics).unwrap()
}

#[test]
fn partial_native_reads_never_establish_a_healthy_queue_from_missing_or_unowned_requests() {
    for rows in [
        vec![],
        vec![grant("42", ExecutionGrantState::Granted)],
        vec![unassociated(grant("41", ExecutionGrantState::Waiting))],
    ] {
        let snapshot = partial_snapshot(rows);
        assert!(finding_at_point(&snapshot).is_none());
        assert!(matches!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                own_check(&memory_queue::DECLARATION).evidence_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    &culprit_check_kit::Contributions::default(),
                )
            },
            culprit_model::check_evidence::CheckEvidence::Insufficient(_)
        ));
        let report = {
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(!report.findings.iter().any(|finding| finding.check == "memory-queue"));
        assert_eq!(
            report.assessments.iter().find(|assessment| assessment.check == "memory-queue").unwrap().status,
            CheckStatus::InsufficientEvidence
        );
    }
}

#[test]
fn the_pipeline_keeps_native_positive_evidence_without_an_unrelated_aggregate_signal() {
    for state in [SourceState::Collected, SourceState::Partial] {
        let mut snapshot = snapshot(vec![grant("41", ExecutionGrantState::Waiting)]);
        snapshot.sources.last_mut().unwrap().state = state;
        assert!(matches!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                own_check(&memory_queue::DECLARATION).evidence_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    &culprit_check_kit::Contributions::default(),
                )
            },
            culprit_model::check_evidence::CheckEvidence::Insufficient(_)
        ));
        let report = {
            let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let finding = report.findings.iter().find(|finding| finding.check == "memory-queue").unwrap();
        assert_eq!(finding.actionability, Actionability::Information);
        assert!(observed_text(finding).contains("waiting_marker"));
        assert_eq!(
            report.assessments.iter().find(|assessment| assessment.check == "memory-queue").unwrap().status,
            CheckStatus::Findings
        );
    }
}

#[test]
fn an_independent_aggregate_queue_never_supplies_severity_time_or_sql_authority() {
    let mut snapshot =
        snapshot(vec![grant("41", ExecutionGrantState::Waiting), grant("42", ExecutionGrantState::Granted)]);
    snapshot
        .pressure
        .as_mut()
        .unwrap()
        .signals
        .push(culprit_mssql::resources::scan_pressure::signals::pending_grants_signal(20.0));
    let native = finding_at_point(&snapshot).unwrap();
    let all = test_own_run(&memory_queue::DECLARATION, &snapshot);
    assert_eq!(all.len(), 2, "independent populations cannot be joined by matching counts or a scan container");
    assert_eq!(native.severity, Severity::Low);
    let generic = all.iter().find(|finding| finding.id != native.id).unwrap();
    assert_eq!(generic.severity, Severity::Medium);
    assert!(!observed_text(generic).contains("waiting_marker"));
    let original_id = &native.id;
    snapshot.taken_at = "2040-01-01T00:00:00Z".into();
    assert_eq!(
        &finding_at_point(&snapshot).unwrap().id,
        original_id,
        "a host clock cannot move the recorded native point"
    );
}

#[test]
fn missing_foreign_recycled_or_unknown_scope_and_native_clocks_cannot_authorize_context() {
    for state in [SourceState::Collected, SourceState::Partial] {
        for change in [
            "identity",
            "foreign-db",
            "foreign-endpoint",
            "native-engine",
            "scan-database",
            "native-epoch",
            "outside-clock",
            "mixed-clock",
            "missing-clock",
            "source-missing",
            "source-denied",
            "source-empty",
            "source-inapplicable",
            "source-duplicate",
            "recycled-session",
        ] {
            let mut snapshot =
                snapshot(vec![grant("41", ExecutionGrantState::Waiting), grant("42", ExecutionGrantState::Granted)]);
            snapshot.sources.last_mut().unwrap().state = state;
            match change {
                "identity" => snapshot.identity = None,
                "foreign-db" => {
                    let CollectionTarget::Database(database) = &mut captured(&mut snapshot).context.target else {
                        panic!()
                    };
                    database.database = "foreign".into();
                }
                "foreign-endpoint" => {
                    snapshot.identity.as_mut().unwrap().location = culprit_model::identity::DatabaseLocation::Unknown
                }
                "native-engine" => snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES,
                "scan-database" => snapshot.server.database = "foreign".into(),
                "native-epoch" => {
                    let SourcePartition::InstanceLocal { epoch, .. } = &mut captured(&mut snapshot).context.partition
                    else {
                        panic!()
                    };
                    *epoch = None;
                }
                "outside-clock" => captured(&mut snapshot).context.observed_until = "2019-01-01T00:00:00Z".into(),
                "mixed-clock" => captured(&mut snapshot).observations[0].observed_at = "2020-01-01T08:01:01Z".into(),
                "missing-clock" => captured(&mut snapshot).observed_at.clear(),
                "source-missing" => snapshot.sources.retain(|source| source.source != "current request memory"),
                "source-denied" => snapshot.sources.last_mut().unwrap().state = SourceState::Unavailable,
                "source-empty" => snapshot.sources.last_mut().unwrap().state = SourceState::Empty,
                "source-inapplicable" => snapshot.sources.last_mut().unwrap().state = SourceState::NotApplicable,
                "source-duplicate" => snapshot.sources.push(snapshot.sources.last().unwrap().clone()),
                "recycled-session" => {
                    let mut recycled = grant("43", ExecutionGrantState::Waiting);
                    recycled.request.as_mut().unwrap().key.session.id = "41".into();
                    recycled.request.as_mut().unwrap().key.session.generation = "recycled-login".into();
                    captured(&mut snapshot).observations = vec![grant("41", ExecutionGrantState::Waiting), recycled];
                }
                _ => unreachable!(),
            }
            if matches!(change, "native-engine" | "scan-database") {
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                assert_eq!(
                    crate::ResolvedSnapshot::resolve(&snapshot, &roster).err(),
                    Some(culprit_model::EngineRefusal::InvalidSource),
                    "{state:?} {change}",
                );
                continue;
            }
            assert!(finding_at_point(&snapshot).is_none(), "{state:?}: {change}");
        }
    }
}

#[test]
fn temporary_allocations_version_retainers_and_historical_peaks_are_not_reservation_ownership() {
    let allocation_canary = "9007199254740995";
    let peak_canary = Counter::new(u64::MAX);
    let mut holder = grant("42", ExecutionGrantState::Granted);
    holder.granted_kibibytes = Some(Counter::new(0));
    holder.maximum_used_kibibytes = Some(peak_canary);
    let mut snapshot = snapshot(vec![grant("41", ExecutionGrantState::Waiting), holder]);
    snapshot.pressure.as_mut().unwrap().oldest_transaction = Some(OpenTransaction {
        session: "retainer-canary".into(),
        seconds: 3600.0,
        activity: TransactionActivity::Snapshot,
        held_bytes: Some(1073741824.0),
        ..Default::default()
    });
    culprit_mssql::facts::scan::set_task_space(&mut snapshot, Some(serde_json::from_value(json!({
        "source":"task-space", "observed_from":"2020-01-01T08:01:00Z","observed_until":"2020-01-01T08:01:00Z", "observations":[{
            "source":"task-space","observed_at":"2020-01-01T08:01:00Z","task":{"session_id":"42","request_id":"0","execution_context_id":"0"},
            "native_database_id":"2","bytes_per_page":8192,"user_allocated_pages":allocation_canary,"user_deallocated_pages":"0","internal_allocated_pages":"0","internal_deallocated_pages":"0"
        }]})).unwrap())).unwrap();
    let finding = finding_at_point(&snapshot).unwrap();
    assert_eq!(finding.fix.as_ref().unwrap().summary, t!("view.request_memory.waiting.investigation"));
    let text = observed_text(&finding);
    assert!(text.contains("9007199254740993"), "the waiter's requested memory remains original native evidence");
    assert!(!text.contains("retainer-canary"));
    assert!(!text.contains("output_marker"));
    assert!(!text.contains(allocation_canary));
    assert!(!text.contains(&peak_canary.to_string()));
}
