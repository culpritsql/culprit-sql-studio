use super::{
    ActivityPopulation, CaptureIdentity, CaptureRevision, CollectionDescription, DefinitionPayload,
    DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticEpisode, DiagnosticEvidenceRef, DiagnosticFocus,
    DiagnosticLifecycle, DiagnosticPopulation, ExportedRecord, MeasurementScope, NativeIdentity, PageWaitRelation,
    PageWaitRequestState, PayloadUnavailable, SnapshotDataset, SourceContinuity, SourceObservation, SourcePartition,
    StateSnapshotDescription, StateSourceCoverage, TelemetryRecord, actor, after_fifteen_quiet_minutes, digest, frame,
    observe, observe_again,
};
use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotInput;
use crate::telemetry::{ActivityWaitFocus, ActivityWaitFocusResult};
use crate::telemetry::{
    BuiltinRecipeSafety, CollectionManifest, CollectionRequest, CollectionSelection, DiagnosticInvestigationIntent,
    DiagnosticInvestigationLineage, DiagnosticInvestigationOutcome, DiagnosticScope, FocusedRecipeKind,
    ReadWorkMetrics, RecipeAdmission, RecipeCostReceipt, RecipeCostScope, RecipeDescriptor, RecipeExecutionAdmission,
    RecipeSelector, RecordedExecutionFocus, SnapshotSelectionFocus,
};
use culprit_clickhouse_knowledge::evidence::{ClickHouseInvestigation, ClickHouseRequestIdentity, ClickhouseFact};
use culprit_model::native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet};
use culprit_model::{ComponentVersion, SharedResourceIdentity, SharedResourceKind, UtcInstant};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::resources::session_read::{
    NativeReadSettlement, NativeReadWorkIssue, qualification::accounting::RecordedSessionWork,
};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::ReadQueryMetrics;
use culprit_protocol::RecipePurpose;
use culprit_protocol::diagnostic_revision::{FocusIntent, UnseenEnd};
use culprit_protocol::recipes::RecipeSubject;
use culprit_protocol::{
    CollectedFile, CollectionBudget, CollectionStatus, CollectionStop, CollectionSubject, EXPORT_FORMAT_VERSION,
    ReferenceCoverage, TelemetryStream, batch_id,
};

mod page_tasks;
pub(super) mod page_writers;
mod request_memory;

struct Scenario {
    episode: DiagnosticEpisode,
    focus: ActivityWaitFocus,
    recipe: RecipeDescriptor,
    component: ComponentVersion,
    cost_source: CollectionDescription,
    cost_row: ExportedRecord,
}

impl Scenario {
    fn intent(&self) -> DiagnosticInvestigationIntent {
        DiagnosticInvestigationIntent::new(
            &self.episode,
            &self.recipe,
            self.focus.clone().into(),
            &self.component,
            &CollectionBudget::default(),
        )
        .unwrap()
    }
    fn receipt(&mut self) -> &mut RecipeCostReceipt {
        let RecipeAdmission::Measured(receipt) = &mut self.recipe.admission else { panic!() };
        receipt
    }
}

fn scenario() -> Scenario {
    let roster = culprit_portable_roster::builtin_roster();
    let baseline = frame(1, vec![actor()], true);
    let observed = observe(&baseline, None);
    let episode = observed.checkpoint.episodes[0].clone();
    let focus = observed.focuses[0].1.page_wait().unwrap().clone();
    // These are source-owned fixture facts. Core validates their relations/accounting; only the selected source's
    // verifier can authenticate this artifact and decide whether its native work qualifies the recipe.
    let cost_source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: baseline.0.target.clone(),
        source: "fixture-native-cost".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected("fixture-native-cost".into(), 1)],
        }),
    };
    let cost_capture = CaptureIdentity {
        observation_id: "native-cost-observation".into(),
        revision: Some(CaptureRevision {
            outbox_id: "owned-cost-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let cost = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new("owned-native-observer"),
        scope: MeasurementScope::Database,
        counters: vec![NativeCounterSample::gauge(
            "logical_reads",
            12,
            CounterUnit::Count,
            MeasurementScope::Database,
            "native-observer",
            "logical_reads",
        )],
        properties: Default::default(),
    };
    let cost_row = ExportedRecord::new_in(
        &cost_source,
        &cost_capture,
        TelemetryRecord::Operational(crate::Observation::sample(
            cost_source.source.clone(),
            cost.key().unwrap(),
            crate::ObservationBody::CounterSet(Box::new(cost)),
        )),
        crate::test_support::engine(&roster, &cost_source.target.engine()),
    )
    .unwrap();
    let evidence =
        DiagnosticEvidenceRef::from_export(&cost_source, &digest(b"immutable-native-cost-manifest"), &cost_row, 0)
            .unwrap();
    let component = ComponentVersion::package("fixture-native-reader", "1.0.0", Some("native-reader-build-42"));
    let receipt = RecipeCostReceipt {
        purpose: RecipePurpose::Investigation,
        selector: RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWait,
        )),
        recipe_id: "fixture.page-wait-focus".into(),
        recipe_version: 1,
        scope: episode.scope.clone().into(),
        component: component.clone(),
        tested_budget: CollectionBudget {
            page_rows: 1,
            max_snapshot_rows: 1,
            max_queries: 3,
            statement_timeout_ms: 1_000,
            total_timeout_ms: 5_000,
            ..Default::default()
        },
        evidence,
        read_metrics: ReadWorkMetrics {
            connection_work: None,
            native_session_work: None,
            active_tasks: 0,
            untracked_tasks: 0,
            measured_loads: Default::default(),
            templates: vec![ReadQueryMetrics {
                template_id: digest(b"bounded-native-metadata-template"),
                statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                completed_tasks: 2,
                failures: 0,
                timeouts: 0,
                cancellations: 0,
                unconfirmed_cancellations: 0,
                stop_causes: vec![],
                rows_decoded: culprit_model::Counter::new(2),
                charged_value_bytes: culprit_model::Counter::new(4096),
                client_elapsed_ms: 1.25,
                slowest: None,
            }],
        },
    };
    let recipe = RecipeDescriptor {
        id: receipt.recipe_id.clone(),
        version: receipt.recipe_version,
        late_by_seconds: 0,
        purpose: RecipePurpose::Investigation,
        selector: RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWait,
        )),
        subjects: vec![RecipeSubject::Database],
        budget: CollectionBudget::default(),
        admission: RecipeAdmission::Measured(Box::new(receipt)),
        keeps_seconds: None,
        uses: None,
    };
    Scenario { episode, focus, recipe, component, cost_source, cost_row }
}

#[test]
fn an_immutable_question_preserves_its_parent_tested_budget_and_independent_native_cost_reference() {
    let scenario = scenario();
    let intent = scenario.intent();
    assert!(intent.is_valid());
    assert!(intent.matches_admission(
        &scenario.episode,
        &scenario.recipe,
        &scenario.component,
        &CollectionBudget::default()
    ));
    assert_eq!(intent.focus, DiagnosticFocus::from(scenario.focus.clone()));
    assert_ne!(intent.qualification.measured().unwrap().evidence.capture, intent.focus.parent().capture);
    let RecipeAdmission::Measured(receipt) = &scenario.recipe.admission else { panic!() };
    assert_eq!(intent.qualification.budget(), &receipt.tested_budget);
    let encoded = serde_json::to_value(&intent).unwrap();
    for field in ["recipe_id", "recipe_version", "budget"] {
        assert!(encoded.get(field).is_none(), "the approval already owns {field}");
    }
    assert_eq!(intent.episode_revision, scenario.episode.revision);
    assert_eq!(
        DiagnosticEvidenceRef::from_export(
            &scenario.cost_source,
            &intent.qualification.measured().unwrap().evidence.manifest_sha256,
            &scenario.cost_row,
            intent.qualification.measured().unwrap().evidence.row_ordinal,
        )
        .unwrap(),
        intent.qualification.measured().unwrap().evidence,
        "artifact authentication and native-cost interpretation still belong to the selected source's verifier",
    );
    let restored: DiagnosticInvestigationIntent =
        serde_json::from_slice(&serde_json::to_vec(&intent).unwrap()).unwrap();
    assert_eq!(restored, intent);
    assert_eq!(restored.key().unwrap(), intent.key().unwrap());
}

#[test]
fn package_version_alone_and_unqualified_routes_cannot_construct_investigation_intents() {
    let mut unqualified = scenario();
    unqualified.recipe.admission = RecipeAdmission::Unqualified;
    assert!(unqualified.recipe.is_valid());
    assert!(
        DiagnosticInvestigationIntent::new(
            &unqualified.episode,
            &unqualified.recipe,
            unqualified.focus.clone().into(),
            &unqualified.component,
            &CollectionBudget::default(),
        )
        .is_err()
    );
    let mut scenario = scenario();
    scenario.component.revision = None;
    assert!(!scenario.component.identifies_build());
    let component = scenario.component.clone();
    scenario.receipt().component = component;
    assert!(!scenario.recipe.is_valid());
}

#[test]
fn exact_receipt_digest_prevents_float_equality_from_substituting_different_accounting_bytes() {
    let mut scenario = scenario();
    scenario.receipt().read_metrics.templates[0].client_elapsed_ms = 0.0;
    let intent = scenario.intent();
    let mut changed = scenario.recipe.clone();
    let RecipeAdmission::Measured(receipt) = &mut changed.admission else { panic!() };
    receipt.read_metrics.templates[0].client_elapsed_ms = -0.0;
    assert_eq!(receipt.as_ref(), intent.qualification.measured().unwrap(), "numeric equality is not receipt identity");
    assert_ne!(receipt.proof().unwrap(), intent.qualification.measured().unwrap().proof().unwrap());
    assert!(!intent.matches_admission(&scenario.episode, &changed, &scenario.component, &CollectionBudget::default(),));
}

#[test]
fn an_approval_whose_measurement_was_exchanged_under_the_same_name_admits_no_question() {
    let mut scenario = scenario();
    let intent = scenario.intent();
    let approved = intent.qualification.measured().unwrap().clone();
    let budget = CollectionBudget::default();
    assert!(intent.matches_admission(&scenario.episode, &scenario.recipe, &scenario.component, &budget));
    scenario.receipt().evidence.manifest_sha256 = digest(b"another measurement").into();
    assert_eq!(scenario.receipt().key().unwrap(), approved.key().unwrap(), "every reader sees the same");
    assert!(!intent.matches_admission(&scenario.episode, &scenario.recipe, &scenario.component, &budget));
}

#[test]
fn every_caller_ceiling_must_accommodate_the_exact_tested_budget_without_resizing_the_work() {
    let scenario = scenario();
    let intent = scenario.intent();
    assert!(intent.matches_admission(
        &scenario.episode,
        &scenario.recipe,
        &scenario.component,
        &CollectionBudget::upper_limits()
    ));
    for field in [
        "page_rows",
        "max_snapshot_rows",
        "page_bytes",
        "total_bytes",
        "max_sql_bytes",
        "max_plan_bytes",
        "max_pages",
        "max_queries",
        "statement_timeout_ms",
        "total_timeout_ms",
    ] {
        let mut ceiling = intent.qualification.budget().clone();
        match field {
            // These dimensions are already at the protocol minimum: a forbidden zero must not be repaired.
            "page_rows" => ceiling.page_rows = 0,
            "max_snapshot_rows" => ceiling.max_snapshot_rows = 0,
            "page_bytes" => ceiling.page_bytes /= 2,
            "total_bytes" => ceiling.total_bytes /= 2,
            "max_sql_bytes" => ceiling.max_sql_bytes /= 2,
            "max_plan_bytes" => ceiling.max_plan_bytes /= 2,
            "max_pages" => ceiling.max_pages -= 1,
            "max_queries" => ceiling.max_queries -= 1,
            "statement_timeout_ms" => ceiling.statement_timeout_ms -= 1,
            _ => ceiling.total_timeout_ms -= 1,
        }
        assert!(
            !intent.matches_admission(&scenario.episode, &scenario.recipe, &scenario.component, &ceiling),
            "{field}"
        );
        let RecipeAdmission::Measured(receipt) = &scenario.recipe.admission else { panic!() };
        assert_eq!(intent.qualification.budget(), &receipt.tested_budget, "no smaller budget is silently substituted");
    }
}

#[test]
fn scope_epoch_component_recipe_and_receipt_changes_cannot_borrow_an_existing_intent() {
    let scenario = scenario();
    let intent = scenario.intent();
    for changed in
        ["recipe-id", "version", "envelope", "epoch", "population", "scope", "native-cost-proof", "accounting"]
    {
        let mut recipe = scenario.recipe.clone();
        match changed {
            "recipe-id" => recipe.id = "another-source.page-wait-focus".into(),
            "version" => recipe.version += 1,
            "envelope" => recipe.budget.max_queries = intent.qualification.budget().max_queries - 1,
            _ => {
                let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!() };
                match changed {
                    "epoch" => activity_scope(receipt).native_epoch = Some("another-native-epoch".into()),
                    "population" => {
                        activity_scope(receipt).population = DiagnosticPopulation::Activity {
                            population: ActivityPopulation::DefaultDatabaseConnections,
                        }
                    }
                    "scope" => activity_scope(receipt).measurement_scope = MeasurementScope::Server,
                    "native-cost-proof" => receipt.evidence.payload_sha256 = digest(b"different-native-proof").into(),
                    _ => receipt.read_metrics.templates[0].client_elapsed_ms = 2.0,
                }
            }
        }
        assert!(
            !intent.matches_admission(&scenario.episode, &recipe, &scenario.component, &CollectionBudget::default()),
            "{changed}"
        );
    }
    for changed in ["component", "version", "revision"] {
        let mut component = scenario.component.clone();
        match changed {
            "component" => component.component = "another-native-reader".into(),
            "version" => component.version = Some("2.0.0".into()),
            _ => component.revision = Some("different-native-reader-build".into()),
        }
        assert!(
            !intent.matches_admission(&scenario.episode, &scenario.recipe, &component, &CollectionBudget::default()),
            "{changed}"
        );
    }
}

#[test]
fn active_untracked_failed_or_over_budget_measurements_never_form_a_valid_cost_receipt() {
    for invalid in
        ["empty", "active", "untracked", "unfinished", "failure", "queries", "bytes", "overflow", "nan", "revision"]
    {
        let mut scenario = scenario();
        let receipt = scenario.receipt();
        match invalid {
            "empty" => receipt.read_metrics.templates.clear(),
            "active" => receipt.read_metrics.active_tasks = 1,
            "untracked" => receipt.read_metrics.untracked_tasks = 1,
            "unfinished" => receipt.read_metrics.templates[0].completed_tasks = 0,
            "failure" => receipt.read_metrics.templates[0].failures = 1,
            "queries" => receipt.read_metrics.templates[0].completed_tasks = receipt.tested_budget.max_queries + 1,
            "bytes" => {
                receipt.read_metrics.templates[0].charged_value_bytes =
                    culprit_model::Counter::new(u64::from(receipt.tested_budget.total_bytes) + 1)
            }
            "overflow" => {
                receipt.read_metrics.templates[0].charged_value_bytes = culprit_model::Counter::new(u64::MAX);
                let mut second = receipt.read_metrics.templates[0].clone();
                second.template_id = digest(b"second-native-template");
                receipt.read_metrics.templates.push(second);
            }
            "nan" => receipt.read_metrics.templates[0].client_elapsed_ms = f64::NAN,
            _ => receipt.component.revision = None,
        }
        assert!(!receipt.is_valid(), "{invalid}");
        assert!(receipt.key().is_err(), "{invalid}");
        assert!(!scenario.recipe.is_valid(), "{invalid}");
    }
}

#[test]
fn full_intent_identity_binds_receipt_revision_and_budget_while_stage_identity_deduplicates_them() {
    let scenario = scenario();
    let first = scenario.intent();
    let original = first.key().unwrap();
    let stage = first.episode_stage_key().unwrap();
    for changed in ["revision", "parent", "recipe", "receipt", "budget"] {
        let mut other = first.clone();
        match changed {
            "revision" => other.episode_revision = "2".parse().unwrap(),
            "parent" => other.focus.activity_participant_mut().unwrap().parent.row_ordinal += 1,
            "recipe" => {
                other.qualification.measured_mut().unwrap().recipe_version += 1;
            }
            "receipt" => other.qualification.measured_mut().unwrap().evidence.row_ordinal += 1,
            _ => {
                other.qualification.measured_mut().unwrap().tested_budget.max_queries += 1;
            }
        }
        assert!(other.is_valid(), "{changed} still needs external context/authentication");
        assert_ne!(other.key().unwrap(), original, "{changed}");
        assert_eq!(other.episode_stage_key().unwrap(), stage, "{changed}");
    }
    let mut exchanged = first.clone();
    exchanged.focus.activity_participant_mut().unwrap().parent.payload_sha256 = digest(b"another hidden value").into();
    assert_eq!(exchanged.key().unwrap(), original, "the name says nothing about what the row hides");
    assert_ne!(exchanged.proof().unwrap(), first.proof().unwrap());
    assert!(DiagnosticInvestigationLineage::from_intent(&first).unwrap().is_of(&first));
    assert!(!DiagnosticInvestigationLineage::from_intent(&exchanged).unwrap().is_of(&first));
}

/// The row of a run answers the question about it. Until the episode has it, the capture belongs to nobody.
#[test]
fn a_captured_run_is_only_accepted_by_an_episode_that_has_it() {
    let scenario = scenario();
    let mut episode = scenario.episode.clone();
    let target = episode.scope.target.database().unwrap().clone();
    let (node, database, query_id) = ("node-1".into(), "shop".into(), "the-run".into());
    let request = ClickHouseRequestIdentity { node, database, query_id, started_us: 1, ended_us: 2 };
    let asked = ClickHouseInvestigation { target, request, mentioned: None, table: None, earlier_request: None };
    let lookup = ClickhouseFact::ClickHouseInvestigationScope { focus: Box::new(asked) };
    let (parent, scope) = (episode.latest.clone(), episode.scope.clone());
    let focus = RecordedExecutionFocus { parent, scope, lookup: Box::new(lookup.into()) };
    let focus = DiagnosticFocus::RecordedExecution { focus: Box::new(focus) };
    let intent = DiagnosticInvestigationIntent { focus, ..scenario.intent() };
    let capture = episode.latest.capture_ref();
    let captured = DiagnosticInvestigationOutcome::Captured { capture: capture.clone(), found: None };
    let stopped = DiagnosticInvestigationOutcome::Stopped { issue: DiagnosticAnalysisIssue::Interrupted };
    assert!(!intent.accepts_outcome(&episode, &captured));
    assert!(intent.accepts_outcome(&episode, &stopped));
    episode.recorded_run = Some(capture);
    assert!(intent.accepts_outcome(&episode, &captured));
    assert!(intent.accepts_outcome(&episode, &stopped));
}

#[test]
fn a_newer_sighting_preserves_owed_work_but_an_ended_request_and_a_rollback_do_not() {
    let scenario = scenario();
    let intent = scenario.intent();
    let original = observe(&frame(1, vec![actor()], true), None);
    let newer = observe(&frame(2, vec![actor()], true), Some(&original.checkpoint));
    assert!(intent.matches_admission(
        &newer.checkpoint.episodes[0],
        &scenario.recipe,
        &scenario.component,
        &CollectionBudget::default()
    ));
    assert_eq!(intent.episode_revision.get(), 1, "the queued origin is immutable");
    let mut later_bound = intent.clone();
    later_bound.episode_revision = "2".parse().unwrap();
    assert!(!later_bound.matches_admission(
        &scenario.episode,
        &scenario.recipe,
        &scenario.component,
        &CollectionBudget::default()
    ));
    let ended = observe(&frame(3, vec![], true), Some(&after_fifteen_quiet_minutes(&newer.checkpoint)));
    let terminal = &ended.revisions[0].episode;
    assert_eq!(terminal.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(terminal.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    assert!(!intent.matches_admission(terminal, &scenario.recipe, &scenario.component, &CollectionBudget::default()));
}

#[test]
fn raw_intent_changes_and_unknown_components_fail_storage_validation_without_repairing_their_identity() {
    let scenario = scenario();
    for invalid in ["id", "revision", "recipe", "budget", "version", "limit", "epoch", "component", "unknown-fields"] {
        let mut encoded = serde_json::to_value(scenario.intent()).unwrap();
        match invalid {
            "id" => encoded["episode_id"] = serde_json::json!("not-a-digest"),
            "revision" => encoded["episode_revision"] = serde_json::json!("01"),
            "recipe" => encoded["recipe_version"] = serde_json::json!(2),
            "budget" => encoded["budget"]["max_queries"] = serde_json::json!(2),
            "version" => encoded["qualification"]["receipt"]["recipe_version"] = serde_json::json!(0),
            "limit" => encoded["qualification"]["receipt"]["tested_budget"]["max_queries"] = serde_json::json!(0),
            "epoch" => encoded["qualification"]["receipt"]["scope"]["data"]["native_epoch"] = serde_json::json!(null),
            "component" => encoded["qualification"]["receipt"]["component"]["version"] = serde_json::json!(null),
            _ => encoded["unrelated_policy"] = serde_json::json!(true),
        }
        match serde_json::from_value::<DiagnosticInvestigationIntent>(encoded) {
            Ok(intent) => {
                assert!(!intent.is_valid(), "{invalid}");
                assert!(intent.key().is_err(), "{invalid}");
            }
            Err(_) => assert!(matches!(invalid, "unknown-fields" | "revision" | "recipe" | "budget"), "{invalid}"),
        }
    }
}

fn completed_result(scenario: &Scenario) -> ActivityWaitFocusResult {
    ActivityWaitFocusResult {
        focus: scenario.focus.clone(),
        observed_from: "2020-01-01T00:02:00Z".into(),
        observed_until: "2020-01-01T00:02:01Z".into(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::Missing,
        wait: PageWaitRelation::Unqualified,
        waiters: None,
    }
}

fn result_source(result: ActivityWaitFocusResult) -> CollectionDescription {
    let source = "native-page-targets".to_owned();
    CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: result.focus.participant().target.clone(),
        source: source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                observed_from: result.observed_from.clone(),
                observed_until: result.observed_until.clone(),
                records: 0,
                sources: vec![StateSourceCoverage::observed(source, 0, false)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result: Box::new(result) }),
        ),
    }
}

fn owner_manifest(scenario: &Scenario) -> CollectionManifest {
    let intent = scenario.intent();
    let capture = CaptureIdentity {
        observation_id: "focused-attempt".into(),
        revision: Some(CaptureRevision {
            outbox_id: "attempt-owner".into(),
            owner_epoch: "2".into(),
            sequence: "3".into(),
        }),
    };
    let stream = TelemetryStream::OperationalSamples;
    CollectionManifest {
        format_version: EXPORT_FORMAT_VERSION,
        capture: capture.clone(),
        started_at: "2026-11-14T12:00:00Z".into(),
        finished_at: None,
        request: CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::focused_wait_snapshot(
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                Box::new(intent.focus.page_wait().unwrap().clone()),
            ),
            budget: intent.qualification.budget().clone(),
        },
        investigation: Some(DiagnosticInvestigationLineage::from_intent(&intent).unwrap()),
        description: None,
        status: CollectionStatus::Incomplete(CollectionStop::Pending),
        source_queries: 0,
        read_metrics: None,
        stopped_read: None,
        directory_synced: true,
        files: vec![CollectedFile {
            batch_id: batch_id(&capture.observation_id, stream).unwrap(),
            stream,
            semantics: stream.semantics(),
            file: format!("{}.part", stream.file_name()),
            status: CollectionStatus::Incomplete(CollectionStop::Pending),
            error_code: None,
            rows: 0,
            bytes: 0,
            pages: 0,
            sha256: None,
        }],
        references: ReferenceCoverage::default(),
    }
}

#[test]
fn public_provenance_never_reuses_an_intent_key_after_the_saved_admission_changes() {
    let intent = scenario().intent();
    let mut saved = DiagnosticInvestigationLineage::from_intent(&intent).unwrap();
    let public = crate::telemetry::publication::lineage(&saved).unwrap();
    assert_eq!(public.intent_key, intent.key().unwrap());
    assert!(serde_json::to_value(&public).unwrap().get("focus").is_none());
    saved.intent.qualification.measured_mut().unwrap().evidence.row_ordinal += 1;
    assert!(!saved.matches_intent(&intent.focus, &intent));
    assert!(crate::telemetry::publication::lineage(&saved).is_err());
}

#[test]
fn initial_owner_lineage_reconstructs_the_exact_intent_without_a_native_source_description() {
    let scenario = scenario();
    let intent = scenario.intent();
    let manifest = owner_manifest(&scenario);
    assert!(manifest.description.is_none());
    assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::Pending));
    let encoded = serde_json::to_vec(&manifest).unwrap();
    let restored: CollectionManifest = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(restored.investigation_intent().unwrap(), Some(&intent));
    let lineage = restored.investigation.as_ref().unwrap();
    assert!(lineage.matches_request(&restored.request));
    assert_eq!(lineage.intent_key, intent.key().unwrap());
    assert_eq!(lineage.checked_intent().unwrap(), &intent);
    assert_eq!(serde_json::to_value(lineage).unwrap()["intent"], serde_json::to_value(&intent).unwrap());

    // The request stands right before it in the file, so the question isn't written twice. The key still covers it.
    let mut other_request = serde_json::to_value(&manifest).unwrap();
    assert_eq!(other_request["investigation"]["intent"]["focus"], "as-requested");
    let asked_at = &intent.focus.activity_participant().unwrap().original_observed_at;
    let changed = other_request["request"].to_string().replace(asked_at.as_str(), "2026-11-14T11:00:00Z");
    assert_ne!(changed, other_request["request"].to_string());
    other_request["request"] = serde_json::from_str(&changed).unwrap();
    let other_request = serde_json::from_value::<CollectionManifest>(other_request).unwrap();
    assert!(other_request.investigation_intent().is_err());

    let mut missing_focus = serde_json::to_value(&manifest).unwrap();
    missing_focus["investigation"]["intent"]
        .as_object_mut()
        .unwrap()
        .remove("focus")
        .expect("the required saved focus");
    assert!(serde_json::from_value::<CollectionManifest>(missing_focus).is_err());

    let mut replaced_focus = manifest;
    replaced_focus
        .investigation
        .as_mut()
        .unwrap()
        .intent
        .focus
        .activity_participant_mut()
        .unwrap()
        .parent
        .row_ordinal += 1;
    assert!(replaced_focus.investigation_intent().is_err());
}

#[test]
fn owner_lineage_rejects_changed_intent_episode_recipe_budget_approval_and_original_parent() {
    let scenario = scenario();
    for changed in
        ["intent-key", "episode", "revision", "recipe-version", "budget", "receipt", "component", "parent", "original"]
    {
        let mut manifest = owner_manifest(&scenario);
        let lineage = manifest.investigation.as_mut().unwrap();
        match changed {
            "intent-key" => lineage.intent_key = culprit_model::Digest::sha256(b"another-admitted-intent"),
            "episode" => lineage.intent.episode_id = digest(b"another-episode"),
            "revision" => lineage.intent.episode_revision = "2".parse().unwrap(),
            "recipe-version" => {
                lineage.intent.qualification.measured_mut().unwrap().recipe_version += 1;
            }
            "budget" => {
                lineage.intent.qualification.measured_mut().unwrap().tested_budget.max_queries += 1;
            }
            "receipt" => lineage.intent.qualification.measured_mut().unwrap().evidence.row_ordinal += 1,
            "component" => {
                lineage.intent.qualification.measured_mut().unwrap().component.revision =
                    Some("another-native-build".into())
            }
            _ => {
                let CollectionSelection::Snapshot {
                    input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Wait { focus, .. }, .. }),
                    ..
                } = &mut manifest.request.selection
                else {
                    panic!()
                };
                if changed == "parent" {
                    focus.participant_mut().parent.row_ordinal += 1;
                } else {
                    focus.participant_mut().original.elapsed_ms = Some(culprit_model::Counter::new(2));
                }
            }
        }
        assert!(manifest.investigation_intent().is_err(), "{changed}");
        assert!(!manifest.investigation.as_ref().unwrap().matches_request(&manifest.request), "{changed}");
    }
}

#[test]
fn owner_lineage_requires_the_same_admitted_request_budget_in_every_dimension() {
    let scenario = scenario();
    for changed in [
        "page_rows",
        "max_snapshot_rows",
        "page_bytes",
        "total_bytes",
        "max_sql_bytes",
        "max_plan_bytes",
        "max_pages",
        "max_queries",
        "statement_timeout_ms",
        "total_timeout_ms",
    ] {
        let mut manifest = owner_manifest(&scenario);
        let budget = &mut manifest.request.budget;
        match changed {
            "page_rows" => budget.page_rows += 1,
            "max_snapshot_rows" => budget.max_snapshot_rows += 1,
            "page_bytes" => budget.page_bytes += 1,
            "total_bytes" => budget.total_bytes += 1,
            "max_sql_bytes" => budget.max_sql_bytes += 1,
            "max_plan_bytes" => budget.max_plan_bytes += 1,
            "max_pages" => budget.max_pages += 1,
            "max_queries" => budget.max_queries += 1,
            "statement_timeout_ms" => budget.statement_timeout_ms += 1,
            _ => budget.total_timeout_ms += 1,
        }
        manifest.request.validate().unwrap();
        assert!(
            manifest.investigation_intent().is_err(),
            "{changed}: a compatible ceiling cannot replace admitted work"
        );
    }
}

#[test]
fn manual_manifests_and_native_results_do_not_infer_automatic_admission() {
    let scenario = scenario();
    let mut manifest = owner_manifest(&scenario);
    manifest.investigation = None;
    manifest.request.budget = CollectionBudget::default();
    manifest.description = Some(result_source(completed_result(&scenario)));
    assert_eq!(manifest.investigation_intent().unwrap(), None);
    assert!(serde_json::to_value(&manifest).unwrap().get("investigation").is_none());
    let result = completed_result(&scenario);
    assert!(result.is_valid());
    let mut encoded = serde_json::to_value(result).unwrap();
    assert!(encoded.get("lineage").is_none());
    encoded["lineage"] =
        serde_json::to_value(DiagnosticInvestigationLineage::from_intent(&scenario.intent()).unwrap()).unwrap();
    assert!(
        serde_json::from_value::<ActivityWaitFocusResult>(encoded).is_err(),
        "native facts cannot impersonate owner provenance"
    );
}

#[test]
fn initial_owner_metadata_rejects_wrong_selection_subject_or_a_contradictory_native_description() {
    let scenario = scenario();
    for changed in ["selection", "subject", "source"] {
        let mut manifest = owner_manifest(&scenario);
        match changed {
            "selection" => manifest.request.selection = CollectionSelection::plain_activity(),
            "subject" => {
                manifest.request.subject = CollectionSubject::Shared {
                    resource: SharedResourceIdentity {
                        engine: culprit_portable_roster::engine_ids::MSSQL,
                        kind: SharedResourceKind::Instance,
                        namespace: NativeIdentity::new("server"),
                        native: NativeIdentity::new("instance"),
                    },
                }
            }
            _ => {
                let mut result = completed_result(&scenario);
                result.focus.participant_mut().original.elapsed_ms = Some(culprit_model::Counter::new(2));
                assert!(result.is_valid(), "the other native result is structurally valid but is not this request");
                manifest.description = Some(result_source(result));
            }
        }
        assert!(manifest.investigation_intent().is_err(), "{changed}");
    }
}

mod provenance;
mod shared;

#[test]
fn native_ownership_must_be_settled_before_client_accounting_can_form_a_cost_receipt() {
    for settlement in
        [NativeReadSettlement::Pending, NativeReadSettlement::Unconfirmed, NativeReadSettlement::Quiescent]
    {
        let mut scenario = scenario();
        let receipt = scenario.receipt();
        receipt.read_metrics.native_session_work =
            Some(Box::new(crate::telemetry::NativeSessionReadWork::from(RecordedSessionWork {
                qualification_work: None,
                settlement,
                issue: Some(NativeReadWorkIssue::MissingFinalObservation),
                interval: None,
            })));
        assert!(receipt.read_metrics.is_valid(), "unavailable native observations remain valid recorded facts");
        assert_eq!(receipt.is_valid(), settlement == NativeReadSettlement::Quiescent, "{settlement:?}");
    }
}

fn activity_scope(receipt: &mut RecipeCostReceipt) -> &mut DiagnosticScope {
    let RecipeCostScope::Activity(scope) = &mut receipt.scope else { panic!() };
    scope
}

#[test]
fn task_holder_cost_receipts_share_the_existing_scoped_identity_and_settled_accounting_requirements() {
    let mut case = scenario();
    case.recipe.id = "fixture.page-task-holder-cost".into();
    case.recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageTaskHolders,
    ));
    let id = case.recipe.id.clone();
    let receipt = case.receipt();
    receipt.recipe_id = id;
    receipt.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageTaskHolders,
    ));
    assert!(receipt.is_valid(), "bounded structural evidence alone never grants native admission");
    assert!(case.recipe.is_valid());
    let RecipeAdmission::Measured(receipt) = &case.recipe.admission else { panic!() };
    assert!(receipt.matches_recipe(&case.recipe));
    for defect in ["epoch", "reference", "active-work", "query-limit"] {
        let mut invalid = (**receipt).clone();
        match defect {
            "epoch" => activity_scope(&mut invalid).native_epoch = None,
            "reference" => invalid.evidence.payload_sha256 = "unverified".into(),
            "active-work" => invalid.read_metrics.active_tasks = 1,
            _ => invalid.tested_budget.max_queries = 1,
        }
        assert!(!invalid.is_valid(), "{defect}");
    }
    let mut unsupported = (**receipt).clone();
    unsupported.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::CacheEntryMemory,
    ));
    assert!(!unsupported.is_valid(), "a cache lookup has no incident-triggered focused-intent cost contract");
}

#[test]
fn builtin_admission_retains_the_exact_original_scope_and_caller_limits_without_measured_cost_evidence() {
    let mut scenario = scenario();
    scenario.component.revision = None;
    assert!(!scenario.component.identifies_build(), "measured receipts still require build identity");
    let policy = BuiltinRecipeSafety {
        id: "fixture.reader-safety".into(),
        version: 1,
        recipe_id: scenario.recipe.id.clone(),
        recipe_version: scenario.recipe.version,
        purpose: scenario.recipe.purpose,
        selector: scenario.recipe.selector.clone(),
        component: scenario.component.clone(),
        templates_sha256: digest(b"actual-selected-fixture-template-set"),
        budget: scenario.recipe.budget.clone(),
    };
    scenario.recipe.admission = RecipeAdmission::BuiltinSafety(Box::new(policy));
    let caller = CollectionBudget { max_queries: 1, ..CollectionBudget::default() };
    let intent = DiagnosticInvestigationIntent::new(
        &scenario.episode,
        &scenario.recipe,
        scenario.focus.clone().into(),
        &scenario.component,
        &caller,
    )
    .unwrap();
    assert_eq!(intent.qualification.budget().max_queries, 1);
    assert_eq!(intent.qualification.scope().as_activity(), Some(&scenario.episode.scope));
    assert!(intent.qualification.measured().is_none());
    assert!(intent.qualification.cost_evidence().is_none());
    assert!(intent.matches_admission(&scenario.episode, &scenario.recipe, &scenario.component, &caller));
    let restored: DiagnosticInvestigationIntent =
        serde_json::from_str(&serde_json::to_string(&intent).unwrap()).unwrap();
    assert_eq!(restored.key().unwrap(), intent.key().unwrap());
    let mut replaced = scenario.recipe.clone();
    let RecipeAdmission::BuiltinSafety(policy) = &mut replaced.admission else { panic!() };
    policy.templates_sha256 = digest(b"changed-reader");
    assert!(!intent.matches_admission(&scenario.episode, &replaced, &scenario.component, &caller));
    let mut foreign = scenario.episode.clone();
    foreign.scope.native_epoch = Some("another-original-epoch".into());
    assert!(!intent.matches_episode(&foreign));
    assert!(std::mem::size_of::<RecipeExecutionAdmission>() <= 128, "actual authority enum storage must stay bounded");
}

/// The search for questions can find a reason that would end an answered question a second time, such as a limit that was
/// changed since.
#[test]
fn an_answer_that_lacks_something_keeps_its_reason_whatever_a_search_finds() {
    let (mut scenario, at) = (scenario(), "2020-01-01T01:00:00Z");
    let found = DiagnosticAnalysisIssue::CostUnqualified;
    let open = scenario.episode.leave_unasked(None, found.clone(), at).unwrap().unwrap().episode;
    assert_eq!((open.analysis, open.issue.as_ref()), (DiagnosticAnalysisStatus::Deferred, Some(&found)));

    let lacks = Some(DiagnosticAnalysisIssue::BudgetExhausted);
    (scenario.episode.analysis, scenario.episode.issue) = (DiagnosticAnalysisStatus::Partial, lacks);
    assert!(scenario.episode.leave_unasked(None, found, at).unwrap().is_none());
    let queued = scenario.episode.leave_unasked(None, DiagnosticAnalysisIssue::Queued, at).unwrap().unwrap().episode;
    assert_eq!(queued.issue, Some(DiagnosticAnalysisIssue::Queued), "another question is on its way");
}

/// Only a page that many wait for is worth another read after one that came too late.
#[test]
fn only_the_question_about_a_contended_page_stays_open_after_a_read_that_came_too_late() {
    let mut episode = scenario().episode;
    let late = Some(DiagnosticAnalysisIssue::NativeContextGone);
    (episode.analysis, episode.issue) = (DiagnosticAnalysisStatus::Unresolved, late);
    assert!(episode.seen_waits().is_some() && episode.may_ask_again());
    let mut without_answer = episode.clone();
    without_answer.issue = Some(DiagnosticAnalysisIssue::EvidenceUnavailable);
    assert!(!without_answer.may_ask_again(), "another read would bring the same");
    episode.recurrence = None;
    assert!(!episode.may_ask_again());
}

#[test]
fn a_result_that_cannot_be_used_ends_its_question_without_an_answer() {
    let (scenario, at) = (scenario(), "2020-01-01T01:00:00Z");
    let intent = scenario.intent();
    let result = scenario.episode.latest.capture_ref();
    let unanswered = scenario.episode.leave_unanswered(&intent, &result, at).unwrap().unwrap().episode;
    assert_eq!(unanswered.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(unanswered.issue, Some(DiagnosticAnalysisIssue::EvidenceUnavailable));
    assert_eq!((&unanswered.lifecycle, &unanswered.latest), (&scenario.episode.lifecycle, &scenario.episode.latest));
    assert!(!unanswered.has_owed_question());
    assert!(unanswered.leave_unanswered(&intent, &result, at).unwrap().is_none());
    assert!(unanswered.drop_answer(&intent, None, at).unwrap().is_none());

    let rule = Some("fixture.answer".to_owned());
    let dropped = scenario.episode.drop_answer(&intent, rule.clone(), at).unwrap().unwrap().episode;
    assert_eq!(dropped.analysis, DiagnosticAnalysisStatus::Deferred);
    assert_eq!(dropped.issue, Some(DiagnosticAnalysisIssue::NotPlanned { rule }));
    assert!(dropped.needs_question(&intent.focus), "another try can still bring an answer that fits");

    let lost = scenario.episode.lose_history(&intent, at).unwrap().unwrap().episode;
    assert_eq!((lost.analysis, &lost.issue), (unanswered.analysis, &unanswered.issue));
    assert_eq!(lost.lifecycle, DiagnosticLifecycle::Uncertain);
    assert!(lost.lose_history(&intent, at).unwrap().is_none());
}

/// The collector writes this without a new sample, so the saved incident alone has to prove it.
#[test]
fn an_incident_of_a_database_that_nobody_reads_ends_once_and_claims_nothing() {
    let (scenario, at) = (scenario(), "2020-01-01T01:00:00Z");
    let ended = scenario.episode.stop_observing(at).unwrap().unwrap();
    assert!(ended.is_valid());
    let episode = &ended.episode;
    assert_eq!(ended.inputs, std::slice::from_ref(&episode.latest), "only the sample that saw the trouble last");
    assert_eq!((episode.lifecycle, &episode.recovery), (DiagnosticLifecycle::NoLongerObserved, &None));
    let unread = DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: None };
    assert_eq!((episode.analysis, &episode.issue), (DiagnosticAnalysisStatus::Unresolved, &Some(unread)));
    assert_eq!((&episode.last_seen_at, &episode.latest), (&scenario.episode.last_seen_at, &scenario.episode.latest));
    assert!(scenario.episode.retained_in_checkpoint() && !episode.retained_in_checkpoint());
    assert!(episode.stop_observing(at).unwrap().is_none(), "it ends once");

    assert!(scenario.episode.ends_without_proof_with(&ended));
    let answered = scenario.episode.lose_history(&scenario.intent(), at).unwrap().unwrap();
    assert!(!scenario.episode.ends_without_proof_with(&answered), "this one says more");
    let mut claims_more = ended.clone();
    claims_more.episode.lifecycle = DiagnosticLifecycle::Uncertain;
    assert!(!scenario.episode.ends_without_proof_with(&claims_more));

    // The end of one whose server nobody reads has the time and the reason.
    let (since, until) = (UtcInstant::parse("2020-01-01T00:00:00Z").unwrap(), ended.analyzed_at.clone());
    let lost = scenario.episode.lose_server(&since, &until).unwrap().unwrap();
    assert!(lost.is_valid() && scenario.episode.ends_without_proof_with(&lost));
    assert_eq!((lost.episode.lifecycle, &lost.episode.recovery), (DiagnosticLifecycle::NoLongerObserved, &None));
    assert_eq!(lost.episode.unseen_end.as_ref().and_then(UnseenEnd::server_unread_since), Some(&since));
    assert!(lost.episode.lose_server(&since, &until).unwrap().is_none(), "it ends once");
    assert!(lost.episode.retained_in_checkpoint(), "the next incident about this names it");
    let mut claims_more = lost.clone();
    claims_more.episode.latest.row_ordinal += 1;
    assert!(!scenario.episode.ends_without_proof_with(&claims_more), "a sample would have to show this");

    // One that nobody can follow ends in the same way, and it names the rule.
    let (rule, now) = (Some("diagnostic.commit.size".to_owned()), ended.analyzed_at.clone());
    let given_up = scenario.episode.stop_following(rule.clone(), &now).unwrap().unwrap();
    assert!(given_up.is_valid() && scenario.episode.ends_without_proof_with(&given_up));
    let episode = &given_up.episode;
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::NotFollowed);
    assert_eq!(episode.not_followed.as_ref().map(|ended| (&ended.rule, &ended.since)), Some((&rule, &now)));
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::NotPlanned { rule }));
    assert_eq!((&episode.last_seen_at, &episode.latest), (&scenario.episode.last_seen_at, &scenario.episode.latest));
    assert!(episode.retained_in_checkpoint(), "the next incident about this names it");
    assert!(episode.stop_following(None, &now).unwrap().is_none() && episode.stop_observing(at).unwrap().is_none());
    let mut with_a_sample = given_up.clone();
    with_a_sample.episode.latest.row_ordinal += 1;
    assert!(!scenario.episode.ends_without_proof_with(&with_a_sample), "a sample would have to show this");

    // A read that is on its way keeps its incident until its answer is there, or until the next look.
    let mut reading = scenario.episode.clone();
    reading.analysis = DiagnosticAnalysisStatus::Collecting;
    let ended = reading.stop_observing(at).unwrap().unwrap().episode;
    assert_eq!(
        (ended.lifecycle, ended.analysis),
        (DiagnosticLifecycle::NoLongerObserved, DiagnosticAnalysisStatus::Collecting)
    );
    assert!(ended.retained_in_checkpoint());
}
