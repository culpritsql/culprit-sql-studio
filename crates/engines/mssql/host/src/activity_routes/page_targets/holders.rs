//! Composed holder binding, evidence compatibility and identity-receipt conformance over `MssqlBinding`.

use culprit_core::telemetry::MssqlDiagnosticFocus;
use culprit_mssql::request_work::page_waits::{
    PageWaitRelation, holders::PageTaskHolderRelation, writers::PageWriterTargetState,
};
use culprit_protocol::collector_fleet::MissingIdentity;

use super::{capture_activity, capture_page_waits, holder_focus};
use crate::MssqlBinding;
use crate::assertions::{
    compatible_read::{require_readable_source, require_successful_reads},
    page_holder::{NativeHolderEvidence, identity_receipt::*, validate_actual_points},
};
use culprit_core::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::SessionLifecycle,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
};
use culprit_model::{error::ErrorCode, wait_resources::WaitResourceKind};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{self, page_targets as native, replace};
use culprit_protocol::activity::CountedSessions;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, NativeReadContext, ReadQueryMetrics, SourceShutdown,
    TelemetryStream, collector_fleet::DiagnosticAnalysisIssue,
};
use culprit_provider_contract::{TelemetryProvider, TelemetryRequest};
use std::collections::BTreeMap;

struct RetainedScenario {
    activity_source: CollectionDescription,
    page_source: CollectionDescription,
    rows: Vec<ActivityObservation>,
    references: Vec<DiagnosticEvidenceRef>,
    page: PageWaitObservation,
}

impl RetainedScenario {
    async fn new() -> Self {
        let task = native::task_row("0000000000000101", 1);
        Self::from_task(task.clone(), native::task_replies(vec![task])).await
    }

    async fn from_task(activity_row: NativeRow, page_replies: Vec<native::Reply>) -> Self {
        let (activity_source, rows) = capture_activity(vec![activity_row]).await;
        let (page_source, pages) = capture_page_waits(page_replies).await;
        let mut scenario = Self {
            activity_source,
            page_source,
            rows,
            references: Vec::new(),
            page: pages.into_iter().next().unwrap(),
        };
        scenario.rebind_originals();
        scenario
    }

    fn rebind_originals(&mut self) {
        let roster = culprit_portable_roster::builtin_roster();
        let SourceObservation::Activity { snapshot: native, .. } = &mut self.activity_source.observation else {
            panic!()
        };
        native.native_rows = self.rows.len() as u32;
        native.observations = self.rows.len() as u32;
        native.counted = CountedSessions::default();
        native.coverage = StateSourceCoverage::collected(self.activity_source.source.clone(), native.observations);
        let capture = CaptureIdentity {
            observation_id: "controlled-identity-witness-original".into(),
            revision: Some(CaptureRevision {
                outbox_id: "controlled-identity-witness".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        };
        self.references = self
            .rows
            .iter()
            .enumerate()
            .map(|(ordinal, row)| {
                let exported = ExportedRecord::new_in(
                    &self.activity_source,
                    &capture,
                    row.clone().into(),
                    roster.require(&self.activity_source.target.engine()).unwrap(),
                )
                .unwrap();
                DiagnosticEvidenceRef::from_export(
                    &self.activity_source,
                    &digest(b"controlled identity-witness original manifest"),
                    &exported,
                    ordinal as u32,
                )
                .unwrap()
            })
            .collect();
    }

    fn frame(&self, receipts: bool) -> ActivityFrameEvidence<'_> {
        let rows = self
            .rows
            .iter()
            .enumerate()
            .map(|(ordinal, observation)| ActivityFrameRow {
                observation,
                reference: receipts.then(|| &self.references[ordinal]),
            })
            .collect::<Vec<_>>();
        ActivityFrameEvidence::new(&self.activity_source, &rows, true).unwrap()
    }

    fn plan(&self, receipts: bool) -> DiagnosticFocusPlan {
        let (record, reference) = super::retained_page(&self.page_source, &self.page);
        plan_from_later_row(&self.page_source, &record, &reference, &self.frame(receipts)).unwrap()
    }
}

async fn capture_holder(
    focus: &PageTaskHolderFocus,
    replies: Vec<native::Reply>,
) -> (NativeReadContext, PageTaskHolderObservation) {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: culprit_core::facts::mssql::page_task_holders_selection(Box::new(focus.clone())),
        budget: CollectionBudget::default(),
    };
    let (provider, _) = scripted::provider("fixture.invalid", 1433, Some(7), replies).unwrap();
    let mut source = MssqlBinding(provider).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let description = source.describe().await.unwrap();
    let context = description.snapshot_read_context().unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("holder operational page")
    };
    assert!(next_cursor.is_none());
    let [
        TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageTaskHolders(observation))),
            ..
        }),
    ] = records.as_slice()
    else {
        panic!("single holder observation")
    };
    let observation = (**observation).clone();
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    (context, observation)
}

#[tokio::test]
async fn a_page_receipt_cannot_borrow_the_request_capture_scope() {
    let mut focus = holder_focus().await;
    focus.page.source_scope_id = focus.participant.parent.source_scope_id.clone();
    assert!(!focus.is_valid());
}

#[tokio::test]
async fn bound_holder_capture_accepts_observation_and_unavailable_final_index_name_through_binding() {
    let focus = holder_focus().await;
    let (context, observation) = capture_holder(&focus, native::holder_replies()).await;
    assert!(focus.accepts_observation(&context, &observation));
    assert_eq!(observation.before.holder.relation, PageTaskHolderRelation::QualifiedRequest);
    assert_eq!(observation.after.holder.relation, PageTaskHolderRelation::QualifiedRequest);

    let mut unavailable = native::holder_replies();
    unavailable[native::HOLDER_FINAL_HEADER] =
        Ok(vec![replace(&native::header(0, 4144), &[("index_name", Val::Null)])]);
    let (context, observation) = capture_holder(&focus, unavailable).await;
    assert_eq!(observation.target_state, PageWriterTargetState::Unavailable);
    assert!(focus.accepts_observation(&context, &observation));
}

#[tokio::test]
async fn compatibility_requires_an_actual_original_task_without_converting_an_unresolved_holder_into_a_positive() {
    let scenario = RetainedScenario::new().await;
    let roster = MssqlDiagnosticFocus::page_wait_task_requests(&scenario.frame(true)).unwrap().longest_waits().named;
    let mut evidence = NativeHolderEvidence::default();
    assert!(evidence.require_compatibility().is_err());
    assert!(evidence.require_qualified_holder().is_err());
    evidence.observe_page(&scenario.page, &roster).unwrap();
    assert_eq!(evidence.native_task_waits(), 1);
    evidence.require_compatibility().unwrap();
    assert!(!evidence.has_qualified_holder());
    assert!(evidence.require_qualified_holder().is_err());

    for changed in ["session", "request", "statement"] {
        let mut page = scenario.page.clone();
        match changed {
            "session" => page.request.key.session.id = "99".into(),
            "request" => page.request.key.request.as_mut().unwrap().generation = "other-request-generation".into(),
            _ => page.request.statement_identity.as_mut().unwrap().id = "other-statement".into(),
        }
        assert!(evidence.observe_page(&page, &roster).is_err(), "{changed}");
        assert_eq!(evidence.native_task_waits(), 1, "a rejected actor cannot become native compatibility evidence");
    }
}

#[tokio::test]
async fn coordinator_rows_and_physical_io_tasks_cannot_satisfy_native_page_latch_compatibility() {
    let coordinator_row = native::page_wait(42, "PAGELATCH_EX", "7:1:4144");
    let coordinator =
        RetainedScenario::from_task(coordinator_row.clone(), native::coordinator_replies(vec![coordinator_row])).await;
    assert!(coordinator.page.task_wait.is_none());
    let io_task =
        replace(&native::task_row("0000000000000101", 1), &[("task_wait_type", Val::Text("PAGEIOLATCH_EX".into()))]);
    let io = RetainedScenario::from_task(io_task.clone(), native::task_replies(vec![io_task])).await;
    assert_eq!(io.page.task_wait.as_ref().unwrap().resource.kind, WaitResourceKind::PageIo);
    let mut evidence = NativeHolderEvidence::default();
    for scenario in [coordinator, io] {
        assert!(scenario.page.is_valid());
        let roster =
            MssqlDiagnosticFocus::page_wait_task_requests(&scenario.frame(true)).unwrap().longest_waits().named;
        evidence.observe_page(&scenario.page, &roster).unwrap();
    }
    assert!(evidence.require_compatibility().is_err());
    assert_eq!(evidence.native_task_waits(), 0);
}

#[tokio::test]
async fn every_actual_qualified_point_still_requires_the_structured_pointer_and_exact_guarded_request() {
    let focus = holder_focus().await;
    let (context, observation) = capture_holder(&focus, native::holder_replies()).await;
    assert!(focus.accepts_observation(&context, &observation));
    let points = validate_actual_points(&observation, &context).unwrap();
    assert_eq!(points, 2);
    let mut evidence = NativeHolderEvidence::default();
    let scenario = RetainedScenario::new().await;
    let roster = MssqlDiagnosticFocus::page_wait_task_requests(&scenario.frame(true)).unwrap().longest_waits().named;
    evidence.observe_page(&scenario.page, &roster).unwrap();
    evidence.observe_qualified_points(points);
    evidence.require_qualified_holder().unwrap();

    for changed in ["pointer", "request", "statement", "self", "role"] {
        let mut observation = observation.clone();
        let mut context = context.clone();
        match changed {
            "pointer" => observation.before.holder.task.as_mut().unwrap().task_address = "00000000BBBB0001".into(),
            "request" => observation.before.holder.request.as_mut().unwrap().key.request = None,
            "statement" => observation.before.holder.request.as_mut().unwrap().statement_identity = None,
            "self" => {
                let task = observation.page.as_ref().unwrap().task_wait.as_ref().unwrap();
                observation.before.holder.task.as_mut().unwrap().task_address = task.task_address.clone();
            }
            _ => context.database_writable = context.database_writable.map(|writable| !writable),
        }
        assert!(validate_actual_points(&observation, &context).is_err(), "{changed}");
    }
}

#[tokio::test]
async fn sampled_native_coverage_is_allowed_but_a_failed_or_stopped_source_read_is_never_compatibility() {
    let scenario = RetainedScenario::new().await;
    require_readable_source(&scenario.activity_source).unwrap();
    require_readable_source(&scenario.page_source).unwrap();
    let mut metrics = ReadWorkMetrics {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        measured_loads: Default::default(),
        native_session_work: None,
        templates: vec![ReadQueryMetrics {
            template_id: digest(b"original-native-read"),
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
            completed_tasks: 1,
            failures: 0,
            timeouts: 0,
            cancellations: 0,
            unconfirmed_cancellations: 0,
            stop_causes: vec![],
            rows_decoded: culprit_model::Counter::new(1),
            charged_value_bytes: culprit_model::Counter::new(1),
            client_elapsed_ms: 1.0,
            slowest: None,
        }],
    };
    assert!(metrics.is_valid());
    require_successful_reads(&metrics).unwrap();
    metrics.templates[0].failures = 1;
    assert!(metrics.is_valid(), "a fully received source failure can have confirmed close");
    assert!(require_successful_reads(&metrics).is_err());
    for coverage in [
        StateSourceCoverage::unavailable(scenario.page_source.source.clone(), ErrorCode::PermissionDenied, None),
        StateSourceCoverage::not_applicable(scenario.page_source.source.clone()),
        StateSourceCoverage {
            stopped: Some(CollectionStop::SourceUnavailable),
            ..StateSourceCoverage::observed(scenario.page_source.source.clone(), 1, false)
        },
        StateSourceCoverage {
            error_code: Some(ErrorCode::PermissionDenied),
            ..StateSourceCoverage::observed(scenario.page_source.source.clone(), 1, false)
        },
    ] {
        let mut source = scenario.page_source.clone();
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { .. })),
        } = &mut source.observation
        else {
            panic!()
        };
        snapshot.sources = vec![coverage];
        assert!(require_readable_source(&source).is_err());
    }
}

#[tokio::test]
async fn a_withheld_token_keeps_the_actual_rechecks_null_native_fields_and_original_privacy() {
    let original = RetainedScenario::new().await;
    assert!(matches!(original.plan(true), DiagnosticFocusPlan::Ready(_)));
    let task = replace(
        &native::task_row("0000000000000101", 1),
        &[
            ("task_resource_description", Val::Text(native::buffer_resource(4144, "0000000B96434108"))),
            ("task_blocking_address", Val::Null),
            ("task_blocking_session_id", Val::Null),
            ("task_blocking_execution_context_id", Val::Null),
        ],
    );
    let mut replies = native::task_replies(vec![task.clone()]);
    let after = &mut replies[native::TASK_CHECK_AFTER].as_mut().unwrap()[0];
    *after = replace(after, &[("checked_task_wait_type", Val::Null), ("checked_task_resource", Val::Null)]);
    let mut scenario = RetainedScenario::from_task(task, replies).await;
    scenario.rows = original.rows;
    scenario.rebind_originals();
    assert!(scenario.page.statement_identity.is_none() && scenario.page.plan_identity.is_none());
    assert_eq!(scenario.page.after_check.as_ref().unwrap().wait, PageWaitRelation::NoLongerObserved);
    assert!(matches!(
        scenario.page.request.statement,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing }
    ));
    assert!(matches!(
        scenario.plan(true),
        DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity {
            part: MissingIdentity::Statement
        })
    ));
    let frame = scenario.frame(true);
    let receipt = PlannerRefusalReceipt::from_retained(
        &frame,
        &scenario.page_source,
        &scenario.page,
        DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Statement },
    );
    assert_eq!(receipt.raw_current_request_token, TokenComparison::Equal);
    assert_eq!(receipt.qualified_page_statement_token, TokenComparison::CurrentAbsent);
    let value = serde_json::to_value(&receipt).unwrap();
    assert_eq!(value["before_check"], serde_json::to_value(&scenario.page.before_check).unwrap());
    assert_eq!(value["after_check"], serde_json::to_value(&scenario.page.after_check).unwrap());
    assert_eq!(value["native_task"], serde_json::to_value(&scenario.page.task_wait).unwrap());
    assert_eq!(value["native_task"]["blocking_session_id"], serde_json::Value::Null);
    let text = serde_json::to_string(&receipt).unwrap();
    let handle = scenario.rows[0].statement_identity.as_ref().unwrap().for_the_server().unwrap();
    assert!(!text.to_ascii_uppercase().contains(&handle.to_ascii_uppercase()));
    assert!(!text.contains(scenario.references[0].manifest_sha256.as_str()));
    assert!(!text.contains("SELECT"));
    let before = scenario.page.clone();
    let mut outcomes = BTreeMap::new();
    let emitted = (0..MAX_PLANNER_DIAGNOSTIC_SAMPLES + 2)
        .filter_map(|_| {
            next_receipt(
                &mut outcomes,
                &frame,
                &scenario.page_source,
                &scenario.page,
                DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Statement },
            )
        })
        .count();
    assert_eq!(emitted, MAX_PLANNER_DIAGNOSTIC_SAMPLES as usize);
    assert_eq!(outcomes["planner-refusal-diagnostic-samples"], MAX_PLANNER_DIAGNOSTIC_SAMPLES);
    assert_eq!(outcomes["missing-identity:current-page-statement-token"], MAX_PLANNER_DIAGNOSTIC_SAMPLES + 2);
    assert_eq!(scenario.page, before, "witnessing never repairs the original row");
}

#[tokio::test]
async fn the_existing_frame_verdict_distinguishes_a_negative_mars_peer_from_unknown_metadata() {
    for (lifecycle, expected) in [
        (SessionLifecycle::Unknown, GenerationPolicyWitness::NoRecordedRefusal),
        (SessionLifecycle::Connecting, GenerationPolicyWitness::RecordedRefusal),
    ] {
        let mut scenario = RetainedScenario::new().await;
        let mut peer = scenario.rows[0].clone();
        peer.key.request.as_mut().unwrap().id = "77".into();
        peer.session_context = Some(Box::new(ActivitySessionContext {
            lifecycle,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: None,
        }));
        scenario.rows.push(peer);
        scenario.rebind_originals();
        let frame = scenario.frame(true);
        let receipt = PlannerRefusalReceipt::from_retained(
            &frame,
            &scenario.page_source,
            &scenario.page,
            DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Session },
        );
        assert_eq!(receipt.original_request.as_ref().unwrap().generation_policy, expected);
        assert_eq!(receipt.qualified_page_statement_token, TokenComparison::Equal);
        let refused = expected == GenerationPolicyWitness::RecordedRefusal;
        assert_eq!(
            matches!(
                scenario.plan(true),
                DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity {
                    part: MissingIdentity::Session
                })
            ),
            refused
        );
        let mut outcomes = BTreeMap::new();
        receipt.count_missing_prerequisites(&mut outcomes);
        assert_eq!(outcomes.get("missing-identity:original-generation-policy"), refused.then_some(&1));
        let unreceipted = scenario.frame(false);
        let absent_receipt = PlannerRefusalReceipt::from_retained(
            &unreceipted,
            &scenario.page_source,
            &scenario.page,
            DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Session },
        );
        assert!(!absent_receipt.original_request.unwrap().receipt_present);
    }
}

#[tokio::test]
async fn native_zero_sentinels_and_missing_originals_are_not_relabelled_as_holder_identity() {
    for (address, session, context) in [
        (None, None, None),
        (Some("0000000000000000"), Some(0), Some(0)),
        (Some("00000000AAAA0001"), Some(-4), Some(-1)),
    ] {
        let mut scenario = RetainedScenario::new().await;
        let task = scenario.page.task_wait.as_mut().unwrap();
        task.blocking_task_address = address.map(str::to_owned);
        task.blocking_session_id = session;
        task.blocking_execution_context_id = context;
        assert!(task.is_valid());
        let frame = scenario.frame(true);
        let value = serde_json::to_value(PlannerRefusalReceipt::from_retained(
            &frame,
            &scenario.page_source,
            &scenario.page,
            DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Original },
        ))
        .unwrap();
        assert_eq!(value["native_task"]["blocking_task_address"], serde_json::json!(address));
        assert_eq!(value["native_task"]["blocking_session_id"], serde_json::json!(session));
        assert_eq!(value["native_task"]["blocking_execution_context_id"], serde_json::json!(context));
        scenario.rows.clear();
        scenario.rebind_originals();
        let frame = scenario.frame(true);
        let absent = PlannerRefusalReceipt::from_retained(
            &frame,
            &scenario.page_source,
            &scenario.page,
            DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Original },
        );
        assert!(absent.original_request.is_none());
        assert_eq!(absent.raw_current_request_token, TokenComparison::OriginalAbsent);
        assert!(matches!(
            scenario.plan(true),
            DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity {
                part: MissingIdentity::Original
            })
        ));
    }
}

#[tokio::test]
async fn every_unavailable_focus_keeps_its_actual_typed_issue_with_one_shared_diagnostic_ceiling() {
    let task =
        replace(&native::task_row("0000000000000101", 1), &[("task_wait_type", Val::Text("PAGEIOLATCH_EX".into()))]);
    let unsupported = RetainedScenario::from_task(task.clone(), native::task_replies(vec![task])).await;
    let missing_identity = RetainedScenario::new().await;
    let mut changed_source = RetainedScenario::new().await;
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { database_writable, .. })),
        ..
    } = &mut changed_source.page_source.observation
    else {
        panic!()
    };
    *database_writable = database_writable.map(|writable| !writable);
    let scenarios = [
        (&unsupported, true, DiagnosticAnalysisIssue::Unsupported),
        (&missing_identity, false, DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Original }),
        (&changed_source, true, DiagnosticAnalysisIssue::SourceChanged),
    ];
    let mut outcomes = BTreeMap::new();
    let mut emitted = Vec::new();
    for (scenario, receipts, expected) in
        scenarios.into_iter().cycle().take(MAX_PLANNER_DIAGNOSTIC_SAMPLES as usize + 2)
    {
        let DiagnosticFocusPlan::Unavailable(actual) = scenario.plan(receipts) else {
            panic!("actual planner refusal")
        };
        assert_eq!(actual, expected);
        let frame = scenario.frame(receipts);
        if let Some(receipt) =
            next_receipt(&mut outcomes, &frame, &scenario.page_source, &scenario.page, actual.clone())
        {
            let value = serde_json::to_value(receipt).unwrap();
            assert_eq!(value["planner_issue"], serde_json::to_value(&actual).unwrap());
            assert_eq!(value["native_task"], serde_json::to_value(&scenario.page.task_wait).unwrap());
            emitted.push(actual);
        }
    }
    assert_eq!(emitted.len(), MAX_PLANNER_DIAGNOSTIC_SAMPLES as usize);
    assert!(emitted.contains(&DiagnosticAnalysisIssue::Unsupported));
    assert!(emitted.contains(&DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Original }));
    assert!(emitted.contains(&DiagnosticAnalysisIssue::SourceChanged));
    assert_eq!(outcomes["planner-refusal-diagnostic-samples"], MAX_PLANNER_DIAGNOSTIC_SAMPLES);
}
