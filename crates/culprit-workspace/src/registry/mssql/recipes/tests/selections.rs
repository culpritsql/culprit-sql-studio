//! Exercise the installed routes with the same original evidence used by the report and recovery fixtures.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::{
    request_work::{mssql_request_statement_identity, page_waits::capture::ActivityRequestSelector},
    resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
};

use culprit_mssql_portable::capture::MssqlDataset;

use super::*;
use culprit_core::facts::mssql as binding;
use culprit_model::{CaptureIdentity, CaptureRevision, NativeActivityIdentity, plan::digest};
use culprit_mssql::focused_recipe::MssqlFocusedRecipeKind as Focused;
use culprit_mssql::source_read::MssqlQuestion;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
};
use {
    crate::capture_fixtures::{
        cache_entry_memory::cache_entry_memory_comparison_evidence,
        columnstore_rowgroups::{ColumnstoreRowgroupCase, columnstore_rowgroup_evidence},
        current_execution_profile::{ExecutionProfileCase, current_execution_profile_fixture},
        current_request_work::mssql::{MssqlWorkCase, mssql_current_work_evidence},
        full_text_populations::{FullTextPopulationCase, full_text_population_evidence},
        investigations::{
            InvestigationFixture, compiler_admission::compiler_admission_investigation_fixture,
            memory::request_memory_investigation_fixture,
        },
        mssql_metadata_queue::{MssqlMetadataQueueCase, mssql_metadata_queue_evidence},
        object_definitions::tvp_loops::TvpLoopCase,
        output_grant::output_grant_original,
        page_task_holders::{PageTaskHolderCase, page_task_holder_evidence},
        page_waits::shared_page_wait_evidence_cases,
        page_writers::{PageWriterCase, page_writer_evidence},
        query_compilation_followup::query_compilation_followup_original,
        readable_secondary_recovery::readable_secondary_original,
        relational_input_question::relational_input_question_fixture,
        table_memory::{TableMemoryCase, table_memory_evidence},
        temporary_resources::temporary_resource_basis,
        worker_starvation::worker_starvation_basis,
    },
    culprit_core::facts::{EngineFact, MssqlFact},
};

fn record_selection(source: CollectionDescription) -> CollectionSelection {
    source.diagnostic_focus().unwrap().activity_selection().unwrap()
}
fn session_wait_selection(fixture: InvestigationFixture, dataset: MssqlDataset) -> CollectionSelection {
    // The transport fixture uses a private source label. Seal its Activity row under the SQL sessions source.
    let mut source = fixture.baseline_source;
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
        panic!("the SQL sessions fixture needs an instance member");
    };
    member.kind = SharedResourceKind::Instance;
    source.source = culprit_core::source_id::SESSIONS.into();
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("original sessions") };
    snapshot.coverage.source = source.source.clone();
    let row = ExportedRecord::new_in(
        &source,
        &fixture.baseline_record.capture,
        fixture.baseline_record.record.clone(),
        culprit_portable_roster::builtin_roster().require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let mut focus = fixture.intent.focus.activity_participant().unwrap().clone();
    focus.partition = source.partition.clone();
    focus.source = source.source.clone();
    focus.parent = DiagnosticEvidenceRef::from_export(&source, &digest(b"installed SQL sessions"), &row, 0).unwrap();
    let TelemetryRecord::Activity(original) = &row.record else { panic!("selected native session") };
    assert!(focus.matches_parent(&source, original, &focus.parent));
    CollectionSelection::focused_request_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(dataset)), focus)
}
fn sql_scope(source: &CollectionDescription) -> &MssqlFact {
    let Some(EngineFact::Mssql(scope)) = source.observation.engine_scope() else { panic!("SQL Server fixture scope") };
    scope
}
pub(super) fn worker_request(subject: &CollectionSubject) -> CollectionRequest {
    let (mut original, records) = worker_starvation_basis(matches!(subject, CollectionSubject::Shared { .. }));
    if let CollectionSubject::Shared { resource } = subject {
        original.target = CollectionTarget::Shared(resource.clone());
        let SourcePartition::InstanceLocal { member, .. } = &mut original.partition else {
            panic!("instance-local worker source")
        };
        *member = Some(resource.clone());
    }
    let capture = CaptureIdentity {
        observation_id: "controlled-worker-native-basis".into(),
        revision: Some(CaptureRevision {
            outbox_id: "controlled-worker-owner".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let record = ExportedRecord::new_in(
        &original,
        &capture,
        records[0].clone(),
        roster.require(&original.target.engine()).unwrap(),
    )
    .unwrap();
    let basis =
        DiagnosticEvidenceRef::from_export(&original, &digest(b"controlled-worker-native-basis"), &record, 0).unwrap();
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: original.target.clone(),
        question: SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation),
        prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedWorkerQueue),
    };
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &focus.original_context(&original).unwrap()).unwrap();
    assert!(focus.matches_basis(&original, &record, &execution));
    CollectionRequest {
        subject: subject.clone(),
        budget: budgets::bounded("mssql.worker-starvation", &CollectionBudget::upper_limits()),
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
    }
}
fn cleanup_focus() -> (SourceReadFocus, NativeReadContext) {
    let (source, records) = temporary_resource_basis();
    let revision =
        Some(CaptureRevision { outbox_id: "controlled-outbox".into(), owner_epoch: "1".into(), sequence: "1".into() });
    let capture = CaptureIdentity { observation_id: "controlled-cleanup-basis".into(), revision };
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine()).unwrap();
    let row = ExportedRecord::new_in(&source, &capture, records[0].clone(), owner).unwrap();
    let identity = |id: &str| NativeActivityIdentity { id: id.into(), generation: "2020-01-01T07:00:00Z".into() };
    let focus = SourceReadFocus {
        basis: Box::new(
            DiagnosticEvidenceRef::from_export(&source, &digest(b"controlled-cleanup-basis"), &row, 0).unwrap(),
        ),
        target: source.target.clone(),
        question: SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors),
        prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCleanupBoundary {
            session: identity("51"),
            transaction: identity("9001"),
        }),
    };
    (focus, source.snapshot_read_context().unwrap())
}
/// The selection a collector sends for a question, from the original evidence that raised it.
pub(super) fn source_read(question: SourceReadQuestion, subject: &CollectionSubject) -> CollectionSelection {
    let execution = |focus: &SourceReadFocus, context: &NativeReadContext| {
        SourceReadExecutionScope::from_context(focus.question, context).unwrap()
    };
    let (focus, execution) = match question {
        SourceReadQuestion::ReadableSecondaryRecovery => {
            let original = readable_secondary_original(engine_ids::MSSQL);
            (original.focus, original.execution)
        }
        SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation) => return worker_request(subject).selection,
        SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory) => {
            let original = query_compilation_followup_original();
            (original.focus, original.execution)
        }
        SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention) => {
            let original = output_grant_original();
            (original.focus, original.execution)
        }
        SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents) => {
            let original = output_grant_original();
            let mut context = original.source.activity_read_context().unwrap();
            let CollectionTarget::Database(database) = &mut context.target else { panic!("a request's database") };
            // The answer comes from the database's own history, which outlives the process that served the request.
            database.incarnation = Some("controlled-logical-database".into());
            let prerequisite = SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedLogRateWait);
            let focus = SourceReadFocus { question, prerequisite, target: context.target.clone(), ..original.focus };
            let execution = execution(&focus, &context);
            (focus, execution)
        }
        SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors) => {
            let (focus, context) = cleanup_focus();
            let execution = execution(&focus, &context);
            (focus, execution)
        }
        SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext) => {
            let original = relational_input_question_fixture(TvpLoopCase::RepeatedAccess);
            let context = original.focus.original_context(&original.activity_source).unwrap();
            let execution = execution(&original.focus, &context);
            (original.focus, execution)
        }
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile) => {
            let original = current_execution_profile_fixture(ExecutionProfileCase::Observed);
            let context = original.focus.original_context(&original.basis_source).unwrap();
            let execution = execution(&original.focus, &context);
            (original.focus, execution)
        }
        SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions) => {
            // The plan that the same request asks for by its whole context, as a poll names it.
            let original = relational_input_question_fixture(TvpLoopCase::RepeatedAccess);
            let context = original.focus.original_context(&original.activity_source).unwrap();
            let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentRequestPlan { context: plan, .. }) =
                &original.focus.prerequisite
            else {
                panic!("the plan of a request")
            };
            let statements = vec![plan.as_ref().into()];
            let prerequisite = SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedStatements { statements });
            let focus = SourceReadFocus { question, prerequisite, ..original.focus };
            let execution = execution(&focus, &context);
            (focus, execution)
        }
        SourceReadQuestion::Postgres(_) | SourceReadQuestion::Mysql(_) => panic!("a question of another engine"),
    };
    CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) }
}
pub(super) fn selection(selector: RecipeSelector) -> CollectionSelection {
    let from = "2020-01-01T06:00:00Z".to_owned();
    let until = "2020-01-01T07:00:00Z".to_owned();
    match selector {
        RecipeSelector::Source { collection: TelemetryCollection::Snapshot(SnapshotDataset::Settings), source }
            if source == MSSQL_POOL_SETTINGS_SOURCE =>
        {
            binding::resource_pool_settings_selection()
        }
        selector if selector == SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector() => {
            worker_request(&CollectionSubject::Database).selection
        }
        selector if selector == SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions).selector() => {
            source_read(SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions), &CollectionSubject::Database)
        }
        RecipeSelector::Collection(TelemetryCollection::QueryHistory) => {
            CollectionSelection::QueryHistory { from, until }
        }
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory) => {
            CollectionSelection::ResourceHistory { from, until }
        }
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory) => {
            CollectionSelection::DeadlockHistory { from, until, after: None }
        }
        RecipeSelector::Collection(TelemetryCollection::Activity) => CollectionSelection::plain_activity(),
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::CurrentExecutionProfile,
        )))) => {
            source_read(SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile), &CollectionSubject::Database)
        }
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)) => {
            source_read(SourceReadQuestion::ReadableSecondaryRecovery, &CollectionSubject::Database)
        }
        RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) => {
            CollectionSelection::plain_snapshot(dataset)
        }
        RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork) => {
            record_selection(mssql_current_work_evidence(MssqlWorkCase::Observed).0)
        }
        RecipeSelector::Focused(FocusedRecipeKind::Blocking) => {
            record_selection(mssql_metadata_queue_evidence(MssqlMetadataQueueCase::Observed).0)
        }
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(kind)) => match kind {
            Focused::PageWait => {
                let mut selection = shared_page_wait_evidence_cases()
                    .into_iter()
                    .find_map(|(source, _)| source.diagnostic_focus().and_then(|focus| focus.activity_selection()))
                    .expect("recorded original page wait");
                let CollectionSelection::Snapshot { input: Some(SnapshotInput::Focused { focus, .. }), .. } =
                    &mut selection
                else {
                    panic!("a page wait selects its request")
                };
                let SnapshotSelectionFocus::Wait(wait) = focus else { panic!("a page wait selects its request") };
                // The recorded one is a label. The reader looks for the statement that the server named.
                let statement = mssql_request_statement_identity("AABB", 0, -1, 5).unwrap();
                wait.participant_mut().original.statement_identity = Some(statement.clone());
                wait.participant_mut().statement_identity = Some(statement);
                selection
            }
            Focused::PageWaitTasks => {
                let (source, _) = page_task_holder_evidence(PageTaskHolderCase::QualifiedBoth);
                let focus = source.focus().unwrap();
                binding::page_wait_tasks_selection(
                    focus.parent.capture_ref(),
                    Box::new(NativeReadContext {
                        target: focus.target.clone(),
                        partition: focus.partition.clone(),
                        observed_from: focus.original_observed_at.clone(),
                        observed_until: focus.original_observed_at.clone(),
                        database_writable: focus.database_writable,
                    }),
                    vec![ActivityRequestSelector {
                        key: focus.original.key.clone(),
                        statement_identity: focus.statement_identity.clone().unwrap(),
                    }],
                )
            }
            Focused::PageTaskHolders => {
                record_selection(page_task_holder_evidence(PageTaskHolderCase::QualifiedBoth).0)
            }
            Focused::PageWaitWriters => record_selection(page_writer_evidence(PageWriterCase::TargetWriter).0),
            Focused::RequestMemory => {
                session_wait_selection(request_memory_investigation_fixture(), MssqlDataset::CurrentRequestMemory)
            }
            Focused::CompilationAdmission => {
                session_wait_selection(compiler_admission_investigation_fixture(), MssqlDataset::CompilerAdmission)
            }
            Focused::TableMemory => {
                let (source, _) = table_memory_evidence(TableMemoryCase::Exact);
                let MssqlFact::TableMemoryScope { target, .. } = sql_scope(&source) else { panic!("selected table") };
                binding::table_memory_selection(target.clone())
            }
            Focused::FullTextPopulations => {
                let (source, _) = full_text_population_evidence(FullTextPopulationCase::Processing);
                let MssqlFact::FullTextPopulationsScope { target, .. } = sql_scope(&source) else {
                    panic!("selected full-text population")
                };
                binding::full_text_populations_selection(target.clone())
            }
            Focused::ColumnstoreRowgroups => {
                let (source, _) = columnstore_rowgroup_evidence(ColumnstoreRowgroupCase::States);
                let MssqlFact::ColumnstoreRowgroupsScope { target, .. } = sql_scope(&source) else {
                    panic!("selected columnstore rowgroups")
                };
                binding::columnstore_rowgroups_selection(target.clone())
            }
            Focused::CacheEntryMemory => {
                let [(source, _), _] = cache_entry_memory_comparison_evidence();
                let MssqlFact::CacheEntryMemoryScope { focus, .. } = sql_scope(&source) else {
                    panic!("selected cache entry")
                };
                binding::cache_entry_memory_selection(focus.clone())
            }
        },
        _ => panic!("undeclared SQL Server selector {selector:?}"),
    }
}
