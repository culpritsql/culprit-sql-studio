use super::{
    CollectionBudget, CollectionDescription, CollectionRequest, CollectionSelection, ComponentVersion,
    DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticEpisode, DiagnosticEvidenceRef,
    DiagnosticInvestigationIntent, DiagnosticInvestigationLineage, ExportedRecord, FocusedRecipeKind, NativeIdentity,
    RecipeAdmission, RecipeDescriptor, RecipeSelector, SnapshotDataset, SourceContinuity, SourceObservation,
    SourcePartition, StateSnapshotDescription, StateSourceCoverage, TelemetryRecord, actor, digest, frame, observe,
    observe_again, owner_manifest, scenario,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::explanations::IncidentExplanations;
use crate::telemetry::ActivityWait;
use crate::telemetry::DiagnosticFocusPlan;
use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotInput;
use crate::telemetry::{
    ActivityFrameEvidence, ActivityFrameRow, ActivityObservation, DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticCheckpoint,
    DiagnosticFocus, DiagnosticInvestigationOutcome, DiagnosticObservationUpdate, DiagnosticOriginalRow,
    DiagnosticRecoveryProof, PageWaitObservation, observe_diagnostic_later_read,
};
use crate::telemetry::{EngineFocus, MssqlDiagnosticFocus};
use crate::test_support::captures::ReadOnlyFixture;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{CaptureIdentity, CaptureRevision, DatabaseIdentity, ErrorCode, UtcInstant};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS;
use culprit_mssql::request_work::mssql_request_statement_identity;
use culprit_mssql::request_work::page_waits::capture::{AskedRequests, can_be_asked};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticLifecycle, SourceWorkState, activity::ACTIVITY_SESSIONS_SOURCE,
    collector_fleet::MissingIdentity,
};

struct PopulationCase {
    source: CollectionDescription,
    rows: Vec<(DiagnosticEvidenceRef, ActivityObservation)>,
    episodes: Vec<DiagnosticEpisode>,
    recipe: RecipeDescriptor,
    component: ComponentVersion,
}

impl PopulationCase {
    fn new() -> Self {
        Self::with_original_token(true)
    }

    fn with_original_token(known: bool) -> Self {
        Self::with_first_poll(known, Some("CXCONSUMER"))
    }

    fn with_first_poll(known: bool, wait: Option<&str>) -> Self {
        let roster = culprit_portable_roster::builtin_roster();
        let mut first = actor();
        first.key.session.generation = "2020-01-01T00:00:00".into();
        first.key.request.as_mut().unwrap().generation = "2020-01-01T00:00:01".into();
        first.statement_identity = known.then(native_statement);
        first.wait = wait.map(|native_type| ActivityWait {
            class: None,
            identified_resources: Vec::new(),
            native_type: Some(native_type.into()),
            elapsed_ms: None,
            owners: Vec::new(),
            resources: None,
        });
        first.elapsed_ms = Some(culprit_model::Counter::new(420_000));
        let mut second = first.clone();
        second.key.session.id = "52".into();
        let (mut source, parent, _) = frame(1, vec![first.clone(), second.clone()], true);
        let mut owner = crate::telemetry::native_read_context::tests::read_context().partition;
        let SourcePartition::InstanceLocal { epoch, .. } = &mut owner else { panic!() };
        *epoch = Some("native-epoch".into());
        source.partition = owner;
        // SQL Server has a question about the tasks only for its own list of the sessions.
        source.source = ACTIVITY_SESSIONS_SOURCE.into();
        let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        native.coverage.source = source.source.clone();
        native.database_writable = Some(true);
        let input = DiagnosticCaptureRef { source_scope_id: source.captured_range().unwrap().scope_id, ..parent };
        let rows = [first, second]
            .into_iter()
            .enumerate()
            .map(|(ordinal, row)| {
                let exported = ExportedRecord::new_in(
                    &source,
                    &input.capture,
                    TelemetryRecord::from(row.clone()),
                    crate::test_support::engine(&roster, &source.target.engine()),
                )
                .unwrap();
                let reference =
                    DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &exported, ordinal as u32)
                        .unwrap();
                (reference, row)
            })
            .collect::<Vec<_>>();
        let observed = observe_again(&(source.clone(), input, rows.clone()));
        let fixture = scenario();
        let mut recipe = fixture.recipe;
        recipe.id = "fixture.page-wait-task-population".into();
        recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitTasks,
        ));
        let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!() };
        receipt.recipe_id = recipe.id.clone();
        receipt.selector = recipe.selector.clone();
        receipt.scope = observed.checkpoint.episodes[0].scope.clone().into();
        assert!(recipe.is_valid(), "synthetic structural cost data never qualifies a production source");
        Self { source, rows, episodes: observed.checkpoint.episodes, recipe, component: fixture.component }
    }

    fn question(&self, index: usize) -> DiagnosticFocus {
        let (reference, _) = &self.rows[index];
        let episode = self.episodes.iter().find(|episode| episode.first == *reference).unwrap();
        let DiagnosticFocusPlan::Ready(focus) =
            episode.plan_from_poll(&self.recipe.selector, &population_evidence(&self.source, &self.rows)).unwrap()
        else {
            panic!("one native incident and its exact frame")
        };
        *focus
    }

    fn intent(&self, index: usize) -> DiagnosticInvestigationIntent {
        let question = self.question(index);
        let episode = self
            .episodes
            .iter()
            .find(|episode| episode.first == question.activity_participant().unwrap().parent)
            .unwrap();
        DiagnosticInvestigationIntent::new(
            episode,
            &self.recipe,
            question,
            &self.component,
            &CollectionBudget::default(),
        )
        .unwrap()
    }

    fn later(
        &self,
        token: bool,
    ) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
        let roster = culprit_portable_roster::builtin_roster();
        let mut source = self.source.clone();
        let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        native.at = "2020-01-01T00:02:00Z".into();
        native.observed_from = native.at.clone();
        native.observed_until = native.at.clone();
        let mut parent = self.rows[0].0.capture_ref();
        parent.capture.observation_id = "later-native-activity".into();
        parent.capture.revision.as_mut().unwrap().sequence = "101".into();
        parent.manifest_sha256 = digest(b"later-native-activity-manifest").into();
        parent.source_scope_id = source.captured_range().unwrap().scope_id;
        let rows = self
            .rows
            .iter()
            .enumerate()
            .map(|(ordinal, (_, original))| {
                let mut row = original.clone();
                if ordinal == 0 {
                    row.statement_identity = token.then(native_statement);
                }
                let exported = ExportedRecord::new_in(
                    &source,
                    &parent.capture,
                    TelemetryRecord::from(row.clone()),
                    crate::test_support::engine(&roster, &source.target.engine()),
                )
                .unwrap();
                let reference =
                    DiagnosticEvidenceRef::from_export(&source, &parent.manifest_sha256, &exported, ordinal as u32)
                        .unwrap();
                (reference, row)
            })
            .collect();
        (source, parent, rows)
    }

    /// The next poll sees the same requests, and their tasks are asked about again.
    fn polled_again(&self) -> Self {
        let later = self.later(true);
        let episodes = observe_again(&later).checkpoint.episodes;
        let (source, _, rows) = later;
        Self { source, rows, episodes, recipe: self.recipe.clone(), component: self.component.clone() }
    }

    fn result(&self, intent: &DiagnosticInvestigationIntent) -> CollectionDescription {
        let source = "native-page-task-population";
        CollectionDescription {
            target: self.source.target.clone(),
            partition: self.source.partition.clone(),
            source: source.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                    observed_from: "2020-01-01T00:01:01Z".into(),
                    observed_until: "2020-01-01T00:01:02Z".into(),
                    records: 0,
                    sources: vec![StateSourceCoverage::observed(source.into(), 0, false)],
                },
                crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                    database_writable: Some(true),
                    original_activity: Some(intent.focus.parent().capture_ref()),
                }),
            ),
        }
    }
}

#[test]
fn paired_question_retains_the_full_native_frame_context_and_only_the_coordinators_own_wait() {
    let case = PopulationCase::new();
    let question = case.question(0);
    let DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::PageWaitTasks {
        focus,
        original_context,
        original_requests,
    })) = &question
    else {
        panic!()
    };
    assert_eq!(focus.original.wait, case.rows[0].1.wait);
    assert_eq!(**original_context, case.source.activity_read_context().unwrap());
    assert!(question.matches_parent(&case.source, &case.rows[0].1, &case.rows[0].0));
    assert_eq!(question.references().collect::<Vec<_>>(), [&case.rows[0].0]);
    let selection = question.activity_selection().unwrap();
    assert!(matches!(
        &selection,
        CollectionSelection::Snapshot { dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)), input: Some(SnapshotInput::Target(target)) } if matches!(
            target.as_ref(),
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTasksSelection {
                activity,
                original_context: context,
                original_requests: requests,
            }) if *activity == focus.parent.capture_ref() && context == original_context && requests == original_requests
        )
    ));
    assert!(selection.focus().is_none(), "population selection does not claim request-exclusive membership");
    assert!(selection.requires_authenticated_parent());
}

#[test]
fn paired_lineage_restores_the_admitted_question_with_no_native_header_or_no_native_rows() {
    let case = PopulationCase::new();
    let intent = case.intent(0);
    let lineage = DiagnosticInvestigationLineage::from_intent(&intent).unwrap();
    let mut manifest = owner_manifest(&scenario());
    manifest.request = CollectionRequest {
        subject: intent.subject(),
        selection: intent.selection().unwrap(),
        budget: intent.qualification.budget().clone(),
    };
    manifest.investigation = Some(lineage.clone());
    assert_eq!(manifest.investigation_intent().unwrap(), Some(&intent));
    let source = case.result(&intent);
    assert!(source.diagnostic_focus().is_none(), "header cannot supply a lost trigger");
    assert_eq!(lineage.intent_for_source(&source).unwrap(), &intent);
    manifest.description = Some(source);
    assert_eq!(manifest.investigation_intent().unwrap(), Some(&intent));
    let mut encoded = serde_json::to_value(&lineage).unwrap();
    assert!(encoded["intent"].as_object_mut().unwrap().remove("focus").is_some());
    assert!(serde_json::from_value::<DiagnosticInvestigationLineage>(encoded).is_err());
}

#[test]
fn siblings_from_one_original_frame_share_one_population_stage_but_never_one_trigger_receipt() {
    let case = PopulationCase::new();
    let first = case.intent(0);
    let second = case.intent(1);
    assert_ne!(first.episode_id, second.episode_id);
    assert_ne!(first.key().unwrap(), second.key().unwrap());
    assert_eq!(first.episode_stage_key().unwrap(), second.episode_stage_key().unwrap());
    assert_eq!(
        first.focus.activity_participant().unwrap().parent.capture_ref(),
        second.focus.activity_participant().unwrap().parent.capture_ref()
    );
    assert_ne!(first.focus.activity_participant().unwrap().parent, second.focus.activity_participant().unwrap().parent);
}

#[test]
fn changed_result_owner_role_parent_or_private_original_cannot_repair_a_paired_receipt() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let case = PopulationCase::new();
    let intent = case.intent(0);
    let lineage = DiagnosticInvestigationLineage::from_intent(&intent).unwrap();
    for field in ["owner", "epoch", "role", "parent", "clock"] {
        let mut source = case.result(&intent);
        match field {
            "owner" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    panic!()
                };
                member.native.id = "other".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!() };
                *epoch = Some("new-process".into());
            }
            _ => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope:
                        Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                            database_writable,
                            original_activity,
                        })),
                } = &mut source.observation
                else {
                    panic!()
                };
                match field {
                    "role" => *database_writable = None,
                    "parent" => {
                        original_activity.as_mut().unwrap().manifest_sha256 = digest(b"different original").into()
                    }
                    _ => snapshot.observed_from = "2020-01-01T00:00:00Z".into(),
                }
            }
        }
        assert!(lineage.intent_for_source(&source).is_err(), "{field}");
    }
    let mut private = lineage.clone();
    private.intent.focus.activity_participant_mut().unwrap().original.statement =
        culprit_model::plan::DefinitionPayload::sql_with_grammar(
            "SELECT secret FROM private_input",
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
        );
    assert!(private.checked_intent().is_err());
    assert!(!private.matches_request(&CollectionRequest {
        subject: intent.subject(),
        selection: intent.selection().unwrap(),
        budget: intent.qualification.budget().clone()
    }));
}

#[test]
fn only_the_first_receipt_can_authorize_the_population_even_when_a_later_point_has_the_same_native_key() {
    for first_token in [false, true] {
        let case = PopulationCase::with_original_token(first_token);
        let previous = DiagnosticCheckpoint {
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            target: case.source.target.clone(),
            input: case.rows[0].0.capture_ref(),
            watches: Default::default(),
            ended: vec![],
            recorded: vec![],
            episodes: case.episodes.clone(),
        };
        let later = case.later(!first_token);
        let updated = observe(&later, Some(&previous));
        let episode = updated.checkpoint.episodes.iter().find(|episode| episode.first == case.rows[0].0).unwrap();
        assert_ne!(episode.first, episode.latest);
        let later_plan = episode.plan_from_poll(&case.recipe.selector, &population_evidence(&later.0, &later.2));
        if first_token {
            assert!(later_plan.is_err());
        } else {
            assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved);
            assert_eq!(
                episode.issue,
                Some(DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Statement })
            );
            assert_eq!(later_plan.unwrap(), DiagnosticFocusPlan::NotRequired);
        }
        let original_plan =
            episode.plan_from_poll(&case.recipe.selector, &population_evidence(&case.source, &case.rows)).unwrap();
        match original_plan {
            DiagnosticFocusPlan::Ready(question) if first_token => {
                assert!(episode.matches_focus(&question));
                let mut substituted = *question;
                substituted.activity_participant_mut().unwrap().parent = later.2[0].0.clone();
                substituted.activity_participant_mut().unwrap().original_observed_at =
                    later.0.observation.activity().unwrap().at.clone();
                assert!(!episode.matches_focus(&substituted));
            }
            DiagnosticFocusPlan::NotRequired if !first_token => (),
            _ => panic!("later token visibility cannot repair or erase the original receipt"),
        }
    }
}

/// A long-running request gets its general question in any case. Its tasks are asked about first, and only on SQL Server.
/// PostgreSQL has another read for its statement, and what else to ask depends on that.
#[test]
fn the_tasks_come_before_the_general_question_and_never_instead_of_it() {
    use crate::analysis::views::incident_history::tests::first;
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};
    let general = RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork);
    let tasks = PopulationCase::new().question(0).selector();
    let statement = RecipeSelector::Focused(FocusedRecipeKind::Blocking);
    for (engine, expected) in [(MSSQL, vec![tasks, general.clone()]), (POSTGRES, vec![statement, general])] {
        let mut episode = first().episode;
        episode.scope.target = DatabaseIdentity::server(engine, "orders", "db.invalid", 1433, None).into();
        assert_eq!(episode.primary_questions(), expected);
    }
}

/// Nothing in the first poll says that such a request has worker tasks, so a read about them could only find nothing.
#[test]
fn a_request_that_waits_for_something_else_has_no_question_about_its_tasks() {
    for (wait, asked) in [(Some("CXPACKET"), true), (Some("PAGEIOLATCH_SH"), false), (None, false)] {
        let case = PopulationCase::with_first_poll(true, wait);
        let episode = case.episodes.iter().find(|episode| episode.first == case.rows[0].0).unwrap();
        let plan =
            episode.plan_from_poll(&case.recipe.selector, &population_evidence(&case.source, &case.rows)).unwrap();
        assert_eq!(matches!(plan, DiagnosticFocusPlan::Ready(_)), asked, "{wait:?}: {plan:?}");
        assert!(asked || plan == DiagnosticFocusPlan::NotRequired);
    }
}

/// What a read for this question says about the tasks of the first request.
struct TaskRead {
    source: CollectionDescription,
    input: DiagnosticCaptureRef,
    rows: Vec<(DiagnosticEvidenceRef, TelemetryRecord)>,
}

impl TaskRead {
    /// In this minute one task waits for each of these pages.
    fn at(case: &PopulationCase, intent: &DiagnosticInvestigationIntent, minute: u32, pages: &[u32]) -> Self {
        Self::of_tasks(case, intent, minute, pages, |_| {})
    }

    /// The same with something else about each of the tasks.
    fn of_tasks(
        case: &PopulationCase,
        intent: &DiagnosticInvestigationIntent,
        minute: u32,
        pages: &[u32],
        change: impl Fn(&mut PageWaitObservation),
    ) -> Self {
        let at = |second: &str| format!("2020-01-01T00:{minute:02}:0{second}Z");
        let mut source = case.result(intent);
        source.source = PAGE_WAIT_TARGETS.id.into();
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        (snapshot.observed_from, snapshot.observed_until) = (at("1"), at("2"));
        snapshot.records = u32::try_from(pages.len()).unwrap();
        snapshot.sources = vec![StateSourceCoverage::observed(source.source.clone(), snapshot.records, false)];
        let input = DiagnosticCaptureRef {
            capture: CaptureIdentity {
                observation_id: format!("tasks of minute {minute}"),
                revision: Some(CaptureRevision {
                    outbox_id: "tasks".into(),
                    owner_epoch: "1".into(),
                    sequence: (1000 + minute).to_string(),
                }),
            },
            manifest_sha256: digest(b"native-page-task-manifest").into(),
            source_scope_id: source.captured_range().unwrap().scope_id,
        };
        let roster = culprit_portable_roster::builtin_roster();
        let owner = crate::test_support::engine(&roster, &source.target.engine());
        let rows = pages.iter().zip(0..).map(|(page, ordinal)| {
            let mut page = waiting_task(&case.rows[0].1, *page, at);
            change(&mut page);
            let record = TelemetryRecord::Operational(crate::Observation::engine_sample(
                page.source.clone(),
                page.key().unwrap(),
                crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(Box::new(page))),
            ));
            let exported = ExportedRecord::new_in(&source, &input.capture, record.clone(), owner).unwrap();
            let reference =
                DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &exported, ordinal).unwrap();
            (reference, record)
        });
        let rows = rows.collect();
        Self { source, input, rows }
    }

    /// The same read as its saved capture has it.
    fn saved_as(original: &NativeProjection<'_>) -> Self {
        let rows = original.records().iter().zip(0..);
        let rows = rows.map(|(row, ordinal)| (original.reference(ordinal).unwrap(), row.row().record.clone()));
        Self { source: original.source().clone(), input: original.original().clone(), rows: rows.collect() }
    }

    fn observe(
        &self,
        case: &PopulationCase,
        previous: Option<&DiagnosticCheckpoint>,
        intent: Option<&DiagnosticInvestigationIntent>,
    ) -> DiagnosticObservationUpdate {
        let rows = self.rows.iter().map(|(reference, record)| DiagnosticOriginalRow { reference, record });
        let rows = rows.collect::<Vec<_>>();
        let poll = population_evidence(&case.source, &case.rows);
        let at = "2020-01-01T01:00:00Z";
        observe_diagnostic_later_read(&self.source, &self.input, &rows, &poll, previous, at, intent).unwrap()
    }
}

/// A task of this request that waits for this page. `at` is the time of a second in the minute of the read.
fn waiting_task(request: &ActivityObservation, page_id: u32, at: impl Fn(&str) -> String) -> PageWaitObservation {
    let (focus, _, read) = culprit_mssql::test_support::page_waits::holder();
    let (mut page, mut task) = (*read.page.unwrap(), focus.task);
    (task.session_id, task.request_id) = (51, 0);
    (task.observed_at, task.resource.native.id) = (at("1.2"), format!("5:1:{page_id}"));
    (page.observed_from, page.observed_until) = (at("1.2"), at("1.8"));
    page.before_check.as_mut().unwrap().observed_at = at("1.3");
    page.after_check.as_mut().unwrap().observed_at = at("1.7");
    page.observed_address.as_mut().unwrap().page_id = page_id;
    page.target.as_mut().unwrap().header.page_id = page_id;
    (page.resource, page.task_wait) = (task.resource.clone(), Some(task));
    (page.statement_identity, page.plan_identity) = (request.statement_identity.clone(), None);
    page.map_request(|_| request.clone())
}

/// The request can go on for long after its task got the page. Only a read that looked at its tasks can say that.
#[test]
fn a_page_that_no_task_waits_for_any_more_is_over_after_the_quiet_time_of_every_wait() {
    let case = PopulationCase::new();
    let intent = case.intent(0);
    let read = |minute, pages: &[u32]| TaskRead::at(&case, &intent, minute, pages);
    let opened = read(1, &[42]).observe(&case, None, Some(&intent)).checkpoint;
    let [task] = opened.episodes.as_slice() else { panic!("{:?}", opened.episodes) };
    assert_eq!(task.lifecycle, DiagnosticLifecycle::Uncertain);
    let next = |read: &TaskRead, intent| read.observe(&case, Some(&opened), intent);

    let early = next(&read(15, &[]), Some(&intent));
    assert!(early.revisions.is_empty() && early.checkpoint.episodes == opened.episodes, "a wait can come back");
    let unasked = next(&read(17, &[]), None);
    assert!(unasked.revisions.is_empty(), "nobody knows whose tasks this read was for");
    let mut part = read(17, &[]);
    let SourceObservation::Snapshot { snapshot, .. } = &mut part.source.observation else { panic!() };
    snapshot.sources[0].stopped = Some(culprit_protocol::CollectionStop::RowLimit);
    assert!(next(&part, Some(&intent)).revisions.is_empty(), "it didn't see every task");

    let waits = next(&read(17, &[42]), Some(&intent));
    let [again] = waits.checkpoint.episodes.as_slice() else { panic!("{:?}", waits.checkpoint.episodes) };
    assert_eq!((&again.id, again.last_seen_at.as_str()), (&task.id, "2020-01-01T00:17:01.2Z"));

    // Another page has another holder. Its incident is a new one, and the first page is free.
    for pages in [&[][..], &[43]] {
        let last = read(17, pages);
        let over = next(&last, Some(&intent));
        assert_eq!(over.revisions.len(), pages.len() + 1);
        let ended = &over.revisions.iter().find(|revision| revision.episode.id == task.id).unwrap().episode;
        let [kept, others @ ..] = over.checkpoint.episodes.as_slice() else { panic!("its question is still open") };
        assert_eq!((kept, others.len()), (ended, pages.len()));
        assert_eq!((ended.analysis, &ended.issue), (task.analysis, &task.issue));
        assert!(ended.is_valid());
        assert_eq!((ended.lifecycle, &ended.last_seen_at), (DiagnosticLifecycle::Resolved, &task.last_seen_at));
        let capture = last.input.clone();
        assert_eq!(ended.recovery, Some(DiagnosticRecoveryProof::CompleteScope { capture }));
        assert!(others.iter().all(|episode| episode.first == last.rows[0].0));
        // Whoever reads this later has the capture and its question.
        let proof = ended.recovery.as_ref().unwrap();
        let fits = |episode: &DiagnosticEpisode| {
            episode.matches_recovery_header(proof, &last.source, &last.input, Some(&intent))
                && episode.is_absent_from(last.rows.iter().map(|(reference, _)| reference))
        };
        assert!(fits(ended));
        let mut too_soon = ended.clone();
        too_soon.last_seen_at = UtcInstant::parse("2020-01-01T00:05:00Z").unwrap();
        assert!(!fits(&too_soon));
    }
}

/// The tasks of one request take turns, and the newest has often waited for a moment only.
#[test]
fn an_incident_about_a_page_goes_on_with_another_task_that_only_begins_to_wait() {
    let case = PopulationCase::new();
    let intent = case.intent(0);
    let opened = TaskRead::at(&case, &intent, 1, &[42]).observe(&case, None, Some(&intent)).checkpoint;
    let brief = TaskRead::of_tasks(&case, &intent, 17, &[42], |page| {
        let task = page.task_wait.as_mut().unwrap();
        (task.execution_context_id, task.wait_duration_ms) = (7, Some(culprit_model::Counter::new(5)));
    });
    let alone = brief.observe(&case, None, Some(&intent)).checkpoint;
    assert!(alone.episodes.is_empty(), "such a wait opens no incident");

    let again = brief.observe(&case, Some(&opened), Some(&intent)).checkpoint;
    let ([task], [again]) = (opened.episodes.as_slice(), again.episodes.as_slice()) else { panic!("{again:?}") };
    assert_eq!((&again.id, again.last_seen_at.as_str()), (&task.id, "2020-01-01T00:17:01.2Z"));
}

/// The read for one poll opens such an incident. The one for a later poll goes on with it, because it looks at the same
/// request.
#[test]
fn a_read_of_tasks_may_change_only_incidents_that_such_a_read_shows() {
    let case = PopulationCase::new();
    let (intent, next) = (case.intent(0), case.polled_again().intent(0));
    assert_ne!(intent.focus.parent().capture_ref(), next.focus.parent().capture_ref());
    let opened = TaskRead::at(&case, &intent, 1, &[42]).observe(&case, None, Some(&intent)).checkpoint;
    let [task] = opened.episodes.as_slice() else { panic!("{:?}", opened.episodes) };
    assert!(intent.permits_result_episode(task) && next.permits_result_episode(task));
    let sibling = case.episodes.iter().find(|episode| !intent.matches_episode(episode)).unwrap();
    assert!(!intent.permits_result_episode(sibling), "the poll itself shows that one");
}

/// Its newest row is another one than the row that opened it, and has to come from the same run of the server.
#[test]
fn the_newest_row_of_an_incident_about_a_page_counts_only_from_its_own_server() {
    let case = PopulationCase::new();
    let intent = case.intent(0);
    let opened = TaskRead::at(&case, &intent, 1, &[42]).observe(&case, None, Some(&intent)).checkpoint;
    let read = TaskRead::at(&case, &intent, 17, &[42]);
    let again = read.observe(&case, Some(&opened), Some(&intent)).checkpoint;
    let [task] = again.episodes.as_slice() else { panic!("{:?}", again.episodes) };
    let [(newest, record)] = read.rows.as_slice() else { panic!("one task") };
    assert!(task.latest == *newest && task.first != *newest);
    assert_eq!(task.is_contradicted_by(newest, &read.source, record), Some(false));
    let mut restarted = read.source.clone();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut restarted.partition else { panic!() };
    *epoch = Some("another-process".into());
    assert_eq!(task.is_contradicted_by(newest, &restarted, record), Some(true));
}

/// The tasks are asked about beside the general question of the same request, and never the other way round.
#[test]
fn only_the_main_question_takes_others_along() {
    let case = PopulationCase::new();
    let mut intent = case.intent(0);
    let episode = case.episodes.iter().find(|episode| intent.matches_episode(episode)).unwrap();
    assert_eq!(intent.lookups(episode).unwrap(), []);
    let tasks = intent.focus.selector();
    let general = episode.plan_focus(&case.source, &case.rows[0].1, &case.rows[0].0).unwrap();
    let DiagnosticFocusPlan::Ready(general) = general else { panic!("{general:?}") };
    intent.focus = *general;
    let lookups = intent.lookups(episode).unwrap();
    assert_eq!(lookups.into_iter().map(|(lookup, _)| lookup).collect::<Vec<_>>(), [tasks]);
}

/// Whoever opens a saved incident checks its end again. Everything else about these two is right.
#[tokio::test]
async fn a_saved_end_is_refused_if_its_read_came_too_early_or_still_shows_the_page() {
    let case = PopulationCase::new();
    let intent = case.intent(0);
    let saved = async |sequence, minute, pages: &[u32]| {
        let TaskRead { source, rows, .. } = TaskRead::at(&case, &intent, minute, pages);
        let rows = rows.into_iter().map(|(_, record)| record).collect();
        let at = format!("2020-01-01T00:{minute:02}:01Z");
        ReadOnlyFixture::capture_selected(source, rows, sequence, &at, &[EvidenceFamily::OperationalSamples]).await
    };
    let [opened, last, waits] = [saved(1, 1, &[42]).await, saved(2, 17, &[]).await, saved(3, 17, &[42]).await];
    let [opened, last, waits] = [&opened, &last, &waits].map(|capture| capture.verified_original().unwrap());
    let first = TaskRead::saved_as(&opened).observe(&case, None, Some(&intent)).checkpoint;
    let over = TaskRead::saved_as(&last).observe(&case, Some(&first), Some(&intent)).checkpoint;
    let [ended] = over.episodes.as_slice() else { panic!("{:?}", over.episodes) };
    let end =
        |read: &NativeProjection<'_>| Some(DiagnosticRecoveryProof::CompleteScope { capture: read.original().clone() });
    assert_eq!((ended.lifecycle, &ended.recovery), (DiagnosticLifecycle::Resolved, &end(&last)));

    let roster = culprit_portable_roster::builtin_roster();
    let is_believed = |episode: &DiagnosticEpisode, read: &NativeProjection<'_>| {
        IncidentExplanations::new(&[&opened]).for_episode_in(episode, &roster).expect("nobody can check the end");
        IncidentExplanations::new(&[&opened, read]).for_episode_in(episode, &roster).is_ok()
    };
    assert!(is_believed(ended, &last));
    let mut too_early = ended.clone();
    too_early.last_seen_at = UtcInstant::parse("2020-01-01T00:05:00Z").unwrap();
    assert!(!is_believed(&too_early, &last), "a wait can come back until it was away for long enough");
    let mut still_waits = ended.clone();
    still_waits.recovery = end(&waits);
    assert!(!is_believed(&still_waits, &waits));
}

/// Refused, failed or answered: the general question of the same request is still owed exactly as before.
#[test]
fn what_becomes_of_the_tasks_question_never_changes_the_state_of_its_incident() {
    let case = PopulationCase::new();
    let intent = case.intent(0);
    let episode = case.episodes.iter().find(|episode| intent.matches_episode(episode)).unwrap();
    assert!(episode.analysis.needs_work());
    let refused = DiagnosticAnalysisIssue::SourceUnavailable { code: Some(ErrorCode::PermissionDenied), stopped: None };
    let stopped = DiagnosticInvestigationOutcome::Refused { issue: refused.clone() };
    let event = intent.record_attempt(None, SourceWorkState::NotStarted, stopped).unwrap();
    let at = "2020-01-01T00:02:00Z";
    let next = episode.record_investigation(event, at).unwrap().unwrap().episode;
    assert!(next.investigation_event.is_some(), "its history keeps the attempt");
    assert_eq!((next.analysis, &next.issue), (episode.analysis, &episode.issue));
    assert!(episode.defer_question(&intent.focus, refused, at).unwrap().is_none());
    let lost = &case.rows[0].0.capture_ref();
    assert!(episode.leave_unanswered(&intent, lost, at).unwrap().is_none());
}

fn native_statement() -> NativeIdentity {
    mssql_request_statement_identity(&"A1".repeat(64), 0, -1, 7).unwrap()
}

#[test]
fn the_early_population_stage_key_is_the_same_canonical_intent_key_and_separates_original_captures() {
    let case = PopulationCase::new();
    let intent = case.intent(0);
    let original = intent.focus.parent().capture_ref();
    let target = intent.qualification.scope().target();
    assert_eq!(
        intent.focus.selector().population_stage_key(&original, &target).unwrap(),
        intent.episode_stage_key().unwrap()
    );
    let later = case.later(true);
    assert_ne!(
        intent.focus.selector().population_stage_key(&later.1, &target).unwrap(),
        intent.episode_stage_key().unwrap()
    );
}

#[test]
fn the_persisted_task_focus_and_its_recipe_keep_their_original_wire_names() {
    let intent = PopulationCase::new().intent(0);
    let focus = serde_json::to_value(&intent.focus).unwrap();
    assert_eq!(focus["kind"], "page-wait-tasks");
    assert_eq!(serde_json::from_value::<DiagnosticFocus>(focus).unwrap(), intent.focus);
    let selector = serde_json::to_value(intent.focus.selector()).unwrap();
    assert_eq!(selector, serde_json::json!({"kind": "focused", "data": "page-wait-tasks"}));
    assert_eq!(serde_json::from_value::<RecipeSelector>(selector).unwrap(), intent.focus.selector());
}

fn population_evidence<'a>(
    source: &'a CollectionDescription,
    rows: &'a [(DiagnosticEvidenceRef, ActivityObservation)],
) -> ActivityFrameEvidence<'a> {
    let rows = rows
        .iter()
        .map(|(reference, observation)| ActivityFrameRow { observation, reference: Some(reference) })
        .collect::<Vec<_>>();
    ActivityFrameEvidence::new(source, &rows, true).unwrap()
}

#[test]
fn the_population_roster_contains_every_eligible_first_frame_request_without_statement_bodies() {
    let case = PopulationCase::new();
    let frame = population_evidence(&case.source, &case.rows);
    let expected = MssqlDiagnosticFocus::page_wait_task_requests(&frame).unwrap().asked_about(&case.rows[0].1.key);
    let DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::PageWaitTasks { original_requests, .. })) =
        case.question(0)
    else {
        panic!()
    };
    assert_eq!(original_requests, expected);
    assert_eq!((original_requests.named.len(), original_requests.left_out), (2, 0));
    assert!(can_be_asked(&original_requests));
    let text = serde_json::to_string(&original_requests).unwrap();
    assert!(!text.contains("client"));
    assert!(!text.contains("elapsed_ms"));
    assert!(!text.contains("redaction_version"));
    let mut reversed = original_requests.clone();
    reversed.named.reverse();
    assert!(!can_be_asked(&reversed));
    let mut duplicate = original_requests.clone();
    duplicate.named.push(duplicate.named[0].clone());
    assert!(!can_be_asked(&duplicate));
    assert!(!can_be_asked(&AskedRequests { left_out: 1, ..original_requests }), "there was room for that one");
    assert!(!can_be_asked(&AskedRequests { named: vec![], left_out: 0 }));
}

#[test]
fn only_native_request_database_rows_with_original_tokens_enter_the_roster() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut case = PopulationCase::new();
    case.rows[1].1.statement_identity = None;
    let row = &mut case.rows[1];
    let exported = ExportedRecord::new_in(
        &case.source,
        &row.0.capture,
        TelemetryRecord::from(row.1.clone()),
        crate::test_support::engine(&roster, &case.source.target.engine()),
    )
    .unwrap();
    row.0 =
        DiagnosticEvidenceRef::from_export(&case.source, &row.0.manifest_sha256, &exported, row.0.row_ordinal).unwrap();
    let requests = MssqlDiagnosticFocus::page_wait_task_requests(&population_evidence(&case.source, &case.rows))
        .unwrap()
        .longest_waits()
        .named;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].key, case.rows[0].1.key);
    let rows =
        case.rows.iter().map(|(_, observation)| ActivityFrameRow { observation, reference: None }).collect::<Vec<_>>();
    let unreceipted = ActivityFrameEvidence::new(&case.source, &rows, true).unwrap();
    assert!(MssqlDiagnosticFocus::page_wait_task_requests(&unreceipted).is_err());
}

#[test]
fn the_page_task_owner_cannot_borrow_the_name_of_an_unrelated_session_capture() {
    let case = PopulationCase::new();
    // The same rows and the same server, under the name of another capture.
    let mut unrelated = case.source.clone();
    unrelated.source = frame(1, vec![actor()], true).0.source;
    let SourceObservation::Activity { snapshot, .. } = &mut unrelated.observation else { panic!() };
    snapshot.coverage.source = unrelated.source.clone();
    let rows =
        case.rows.iter().map(|(_, observation)| ActivityFrameRow { observation, reference: None }).collect::<Vec<_>>();
    let admitted = ActivityFrameEvidence::new(&case.source, &rows, true).unwrap();
    let other = ActivityFrameEvidence::new(&unrelated, &rows, true).unwrap();
    assert_eq!(admitted.context(), other.context());
    assert!(MssqlDiagnosticFocus::supports_page_task_population(&admitted));
    assert!(!MssqlDiagnosticFocus::supports_page_task_population(&other));
}
