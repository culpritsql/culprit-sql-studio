use super::{
    ActivityBlockingFocusResult, ActivityCaptureHeader, ActivityFrameRow, ActivityObservation, ActivityRequestFocus,
    BlockingReport, CollectionDescription, EngineAccess, SourceObservation, explain_in, explain_in_roster,
    explain_with,
};
use crate::analysis::views::maintenance::tests as native;
use culprit_model::{
    ActivityScopeBasis, CaptureIdentity, CaptureRevision,
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{
        BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership, NativeIdentity, SharedResourceIdentity,
        SharedResourceKind,
    },
    plan::digest,
};
use culprit_model::{MeasurementScope, SourceState, t};
use culprit_protocol::maintenance::MaintenanceDirection;
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, ActivityWaitOwner, DiagnosticEvidenceRef, MAX_BLOCKING_LOOKUPS,
    MAX_BLOCKING_PARTICIPANTS, SourcePartition, TransactionWaitOwner,
    activity::{BlockingClosureDescription, BlockingClosureStatus, MAX_BLOCKING_DEPTH},
};

pub(crate) fn evidence(qualified_original: bool) -> (CollectionDescription, Vec<ActivityObservation>) {
    let pg_id = culprit_portable_roster::engine_ids::POSTGRES;
    let pg_roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&pg_id)).unwrap();
    let pg_grammar = pg_roster.require(&pg_id).unwrap().grammar();
    let mut owner = native::current_for_grammar("43", "VACUUM orders", pg_grammar);
    owner.key.session.generation = "2020-01-01T11:00:43.000000Z".into();
    let mut waiter = native::current_for_grammar("42", "SELECT id FROM orders", pg_grammar);
    waiter.key.session.generation = "2020-01-01T11:00:42.000000Z".into();
    let mut waiter = native::waiting(waiter, &owner);
    for row in [&mut waiter, &mut owner] {
        row.scope = ActivityScopeBasis::SessionDatabase;
    }
    let mut source = native::frame(1);
    source.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "db",
        "fixture.invalid",
        5432,
        None,
    )
    .into();
    let partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::POSTGRES,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("observed-instance-lineage"),
            native: NativeIdentity::new("observed-native-member"),
        }),
        epoch: Some("native-process".into()),
    };
    if qualified_original {
        source.partition = partition.clone();
    }
    let original = source.observation.activity().unwrap();
    let capture = CaptureIdentity {
        observation_id: "original-blocking-capture".into(),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"controlled blocking parent outbox"),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    assert!(waiter.is_valid(), "original fixture request: {waiter:?}");
    let exported = {
        let source: &crate::telemetry::CollectionDescription = &source;
        let roster = culprit_portable_roster::builtin_subset(&[source.target.engine()]).unwrap();
        let owner = roster.require(&source.target.engine()).unwrap();
        crate::telemetry::ExportedRecord::new_in(source, &capture, waiter.clone().into(), owner)
    }
    .unwrap();
    assert!(exported.record.is_valid(), "canonical fixture request: {:?}", exported.record);
    assert_eq!(
        {
            let source: &crate::telemetry::CollectionDescription = &source;
            let roster = culprit_portable_roster::builtin_subset(&[source.target.engine()]).unwrap();
            let owner = roster.require(&source.target.engine()).unwrap();
            crate::telemetry::ExportedRecord::new_in(source, &capture, exported.record.clone(), owner)
        }
        .unwrap(),
        exported,
        "export must be an idempotent boundary before the original receipt is constructed"
    );
    let focus = ActivityRequestFocus {
        parent: DiagnosticEvidenceRef::from_export(&source, &digest(b"original-blocking-manifest"), &exported, 0)
            .unwrap(),
        target: source.target.clone(),
        partition: source.partition.clone(),
        database_writable: original.database_writable,
        source: source.source.clone(),
        epoch: original.epoch.clone().unwrap(),
        original_observed_at: original.at.clone(),
        statement_identity: waiter.statement_identity.clone(),
        original: waiter.clone(),
    };
    let rows = vec![waiter, owner];
    source.partition = partition;
    source.source = "postgres-blocking".into();
    source.observation = SourceObservation::focused_blocking(
        ActivitySnapshotDescription {
            epoch: Some("native-process".into()),
            database_writable: Some(true),
            observed_from: "2020-01-01T12:00:02Z".into(),
            observed_until: "2020-01-01T12:00:03Z".into(),
            at: "2020-01-01T12:00:02.5Z".into(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            native_rows: 2,
            counted: Default::default(),
            observations: 2,
            coverage: StateSourceCoverage::observed("postgres-blocking".into(), 2, false),
        },
        Box::new(ActivityBlockingFocusResult {
            left_out: 0,
            answers: Vec::new(),
            missing: Vec::new(),
            focus,
            binding: if qualified_original {
                FocusedRequestBinding::Matched
            } else {
                FocusedRequestBinding::UnverifiedOriginalScope
            },
            membership: FocusedRequestMembership::Observed,
            request_end: BlockingRequestState::SameStatement,
            closure: BlockingClosureDescription {
                status: BlockingClosureStatus::Observed,
                max_lookups: MAX_BLOCKING_LOOKUPS,
                max_depth: MAX_BLOCKING_DEPTH,
                max_participants: MAX_BLOCKING_PARTICIPANTS,
            },
        }),
        None,
    );
    (source, rows)
}

fn report(source: &CollectionDescription, rows: &[ActivityObservation], complete: bool) -> BlockingReport {
    explain_in_roster(
        source,
        &rows.iter().map(|observation| ActivityFrameRow { observation, reference: None }).collect::<Vec<_>>(),
        complete,
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap()
}

#[test]
fn native_relationships_feed_the_existing_graph_and_maintenance_participation_without_sql_ownership() {
    let (source, rows) = evidence(true);
    let value = report(&source, &rows, true);
    assert_eq!(value.relationships.len(), 1);
    assert!(value.relationships[0].owner_observed);
    let graph = value.blocking.as_ref().unwrap();
    assert_eq!(graph.chains[0].tree.session, "43");
    assert_eq!(rows[0].statement_maintenance, Some(culprit_model::StatementMaintenance::OtherStatement));
    assert_eq!(
        rows[1].statement_maintenance,
        Some(culprit_model::StatementMaintenance::Maintenance { kind: culprit_model::MaintenanceKind::Vacuum })
    );
    let head_context = graph.chains[0].tree.context.as_ref().unwrap();
    assert_eq!(head_context.sql.as_deref(), Some("VACUUM …"));
    assert_eq!(head_context.maintenance, Some(culprit_model::MaintenanceKind::Vacuum));
    assert!(graph.chains[0].headline.contains(&culprit_model::MaintenanceKind::Vacuum.label()));
    assert_eq!(value.maintenance.as_ref().unwrap().entries[0].direction, MaintenanceDirection::BlockingSession);
    assert_eq!(value.source_state, SourceState::Partial);
    assert!(value.limitations.iter().any(|text| text.as_str() == t!("view.blocking.limit.session")));
    assert!(value.limitations.iter().any(|text| text.as_str() == t!("view.blocking.limit.point")));
}

#[test]
fn native_prepared_zero_and_generation_unknown_owners_never_become_sessions_or_first_request_context() {
    let (source, mut rows) = evidence(true);
    rows[0]
        .wait
        .as_mut()
        .unwrap()
        .owners
        .push(ActivityWaitOwner::Transaction { native_id: "0".into(), owner: TransactionWaitOwner::Prepared });
    let value = report(&source, &rows, true);
    assert_eq!(value.relationships.len(), 2);
    assert!(value.limitations.iter().any(|text| text.as_str() == t!("view.blocking.limit.prepared")));
    let prepared = value
        .blocking
        .as_ref()
        .unwrap()
        .chains
        .iter()
        .find(|chain| {
            matches!(
                chain.tree.owner,
                Some(ActivityWaitOwner::Transaction { owner: TransactionWaitOwner::Prepared, .. })
            )
        })
        .unwrap();
    assert!(prepared.tree.context.is_none());
    assert_eq!(prepared.tree.session, "0");
    assert_eq!(prepared.headline, t!("core.blocking.headline.prepared", n = 1, count = "1"));

    rows[0].wait.as_mut().unwrap().owners[0] = ActivityWaitOwner::Session { id: "43".into(), generation: None };
    rows.truncate(1);
    let mut source = source;
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.native_rows = 1;
    snapshot.observations = 1;
    snapshot.coverage.records = 1;
    let unknown = report(&source, &rows, true);
    assert!(unknown.relationships.iter().all(|edge| !edge.owner_observed));
    assert!(unknown.blocking.unwrap().chains.iter().all(|chain| chain.tree.context.is_none()));
}

#[test]
fn a_current_qualified_graph_keeps_the_unqualified_original_and_missing_archive_body_explicit() {
    let (source, rows) = evidence(false);
    let value = report(&source, &rows, true);
    assert_eq!(value.binding, FocusedRequestBinding::UnverifiedOriginalScope);
    assert!(value.blocking.is_some(), "current native relationships remain useful on their own");
    assert!(value.limitations.iter().any(|text| text.as_str() == t!("view.blocking.limit.original_scope")));
    let missing = report(&source, &[], false);
    assert_eq!(missing.native_rows, 2);
    assert_eq!(missing.observed_rows, 0);
    assert_eq!(missing.summary, t!("view.blocking.summary.read_gap"));
    assert!(missing.relationships.is_empty() && missing.blocking.is_none());
    assert!(!missing.read_complete);
}

#[test]
fn final_request_changes_and_limits_preserve_the_original_point_without_claiming_recovery() {
    let (mut source, rows) = evidence(true);
    let SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } =
        &mut source.observation
    else {
        unreachable!()
    };
    result.request_end = BlockingRequestState::Missing;
    result.closure.status = BlockingClosureStatus::DepthLimit;
    let value = report(&source, &rows, true);
    assert_eq!(value.request_end, BlockingRequestState::Missing);
    assert_eq!(value.relationships.len(), 1);
    assert_eq!(value.source_state, SourceState::Partial);
    assert!(value.limitations.iter().any(|text| text.as_str() == t!("view.blocking.limit.request_end")));
    assert!(
        value
            .limitations
            .iter()
            .any(|line| *line == t!("view.blocking.limit.bounds", lookups = "64", depth = "8", participants = "65"))
    );
}

#[test]
fn missing_or_reused_original_is_not_a_healthy_empty_closure_or_an_unrelated_new_statement() {
    let (mut source, _) = evidence(true);
    let SourceObservation::Activity {
        snapshot, header: Some(ActivityCaptureHeader::FocusedBlocking { result }), ..
    } = &mut source.observation
    else {
        unreachable!()
    };
    snapshot.native_rows = 0;
    snapshot.observations = 0;
    snapshot.coverage = StateSourceCoverage::observed(source.source.clone(), 0, false);
    result.binding = FocusedRequestBinding::ParticipantChanged;
    result.membership = FocusedRequestMembership::NotObserved;
    result.request_end = BlockingRequestState::NotRead;
    result.closure.status = BlockingClosureStatus::NotRead;
    let value = report(&source, &[], true);
    assert_eq!(value.summary, t!("view.blocking.summary.changed"));
    assert!(value.blocking.is_none() && value.relationships.is_empty());
    assert_eq!(value.source_state, SourceState::Partial);
}

#[test]
fn a_reported_same_session_owner_stays_a_positive_relationship_with_an_explicit_request_ownership_gap() {
    let (mut source, mut rows) = evidence(true);
    let waiter = rows[0].key.session.clone();
    rows[0].wait.as_mut().unwrap().owners =
        vec![ActivityWaitOwner::Session { id: waiter.id, generation: Some(waiter.generation) }];
    rows.truncate(1);
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.observations = 1;
    snapshot.native_rows = 1;
    snapshot.coverage.records = 1;
    let value = report(&source, &rows, true);
    assert_eq!(value.relationships.len(), 1);
    assert!(value.relationships[0].reports_waiter_session_id());
    assert!(value.blocking.is_none());
    assert!(value.limitations.iter().any(|text| text.as_str() == t!("view.blocking.limit.self_session")));
    assert_eq!(value.summary, t!("view.blocking.summary.observed", n = 1, count = "1"));
    assert_eq!(value.source_state, SourceState::Partial);
}

#[test]
fn a_wrong_owner_refuses_before_relationship_projection() {
    let (source, rows) = evidence(true);
    let rows = rows.iter().map(|observation| ActivityFrameRow { observation, reference: None }).collect::<Vec<_>>();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let wrong = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
    let frame = super::ActivityFrameEvidence::new(&source, &rows, true).unwrap();
    let result = explain_with(
        &frame,
        &rows,
        |id| {
            EngineAccess::admitted(wrong).require_owner(id)?;
            Ok(wrong)
        },
        |_| panic!("relationship projection ran before owner admission"),
    );
    let expected = culprit_model::error::Error::from(culprit_model::EngineRefusal::InvalidSource);
    assert_eq!(serde_json::to_value(result.unwrap_err()).unwrap(), serde_json::to_value(expected).unwrap());
    assert!(explain_in(&source, &rows, true, wrong).is_err());
}

#[test]
fn malformed_focused_membership_refuses_before_an_excluded_owner() {
    let (source, mut rows) = evidence(true);
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let valid = rows.iter().map(|observation| ActivityFrameRow { observation, reference: None }).collect::<Vec<_>>();
    let excluded = explain_in_roster(&source, &valid, true, &roster).unwrap_err();
    assert_eq!(
        serde_json::to_value(excluded).unwrap(),
        serde_json::to_value(roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap_err()).unwrap()
    );

    rows[0].statement_identity = Some(NativeIdentity::new("different-statement"));
    let malformed =
        rows.iter().map(|observation| ActivityFrameRow { observation, reference: None }).collect::<Vec<_>>();
    let saved = explain_in_roster(&source, &malformed, true, &culprit_portable_roster::builtin_roster()).unwrap_err();
    let admitted = explain_in_roster(&source, &malformed, true, &roster).unwrap_err();
    assert_eq!(saved.message, CollectionStop::InvalidPage.error().message);
    assert_eq!(serde_json::to_value(admitted).unwrap(), serde_json::to_value(saved).unwrap());
}
