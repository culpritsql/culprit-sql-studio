//! Exercise the installed routes with the same original evidence used by the report and recovery fixtures.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::catalog::reads::{
    columnstore_rowgroups::ColumnstoreRowgroups, full_text_populations::FullTextPopulations, table_memory::TableMemory,
};
use culprit_mssql::{
    request_work::{
        mssql_request_statement_identity,
        page_waits::capture::{ActivityRequestSelector, AskedRequests},
    },
    resources::{
        pool::{self, settings::MSSQL_POOL_SETTINGS_SOURCE},
        schedulers,
    },
};

use culprit_mssql::dataset::MssqlDataset;

use super::*;
use crate::mssql::selections as binding;
use culprit_core::Observation;
use culprit_model::{
    ActivityScopeBasis, CaptureIdentity, CaptureRevision, NativeActivityIdentity, SharedResourceIdentity, plan::digest,
    time::SourceContinuity,
};
use culprit_mssql::focused_recipe::MssqlFocusedRecipeKind as Focused;
use culprit_mssql::source_read::{
    MssqlQuestion,
    named_statement::fixture::{asked_after_answer, held_by},
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
};
use {
    crate::mssql::{MssqlFact, saved},
    culprit_core::{
        facts::EngineFact,
        telemetry::fixture::{
            cases::{ColumnstoreRowgroupCase, FullTextPopulationCase, MssqlMetadataQueueCase, TableMemoryCase},
            recorded,
        },
    },
};

fn record_selection(source: CollectionDescription) -> CollectionSelection {
    source.diagnostic_focus().unwrap().activity_selection().unwrap()
}
fn session_wait_selection(
    (mut source, baseline, mut focus): (CollectionDescription, ExportedRecord, ActivityRequestFocus),
    dataset: MssqlDataset,
) -> CollectionSelection {
    // The transport fixture uses a private source label. Seal its Activity row under the SQL sessions source.
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
        panic!("the SQL sessions fixture needs an instance member");
    };
    member.kind = SharedResourceKind::Instance;
    source.source = culprit_core::source_id::SESSIONS.into();
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!("original sessions") };
    snapshot.coverage.source = source.source.clone();
    let row = ExportedRecord::new_in(
        &source,
        &baseline.capture,
        baseline.record,
        culprit_portable_roster::builtin_roster().require(&source.target.engine()).unwrap(),
    )
    .unwrap();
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
/// The poll of a pool in which tasks wait for a worker.
pub(super) fn waiting_pool() -> (CollectionDescription, Vec<TelemetryRecord>) {
    const AT: &str = "2020-01-01T12:00:00Z";
    let pool = pool::fixture::of_process(AT, AT, Some("start"));
    let schedulers = culprit_mssql::read_sources::resources::SCHEDULERS.id;
    let row = Observation::from_counters(schedulers, schedulers::fixture::with_waiting(0, 5)).unwrap();
    let source = CollectionDescription {
        target: CollectionTarget::Shared(pool.before.pool.clone()),
        partition: pool.partition(),
        source: pool::MSSQL_POOL_OPERATIONAL_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            pool::fixture::poll_of(&pool, schedulers, 1, true),
            MssqlFact::MssqlPoolCurrentScope { authority: Box::new(pool) },
        ),
    };
    (source, vec![TelemetryRecord::Operational(row)])
}
pub(super) fn worker_request(subject: &CollectionSubject) -> CollectionRequest {
    let (original, records) = match subject {
        CollectionSubject::Shared { resource } if resource.kind == SharedResourceKind::Pool => waiting_pool(),
        CollectionSubject::Shared { resource } => {
            let (mut original, records) = saved::shared_worker_queue();
            original.target = CollectionTarget::Shared(resource.clone());
            let SourcePartition::InstanceLocal { member, .. } = &mut original.partition else {
                panic!("instance-local worker source")
            };
            *member = Some(resource.clone());
            (original, records)
        }
        _ => saved::worker_queue(),
    };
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
        SourceReadExecutionScope::from_context(focus.question, &original.source_read_context().unwrap()).unwrap();
    assert!(focus.matches_basis(&original, &record, &execution));
    CollectionRequest {
        subject: subject.clone(),
        budget: budgets::bounded("mssql.worker-starvation", &CollectionBudget::upper_limits()),
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
    }
}
fn cleanup_focus() -> (SourceReadFocus, NativeReadContext) {
    let (source, records) = saved::temporary_space();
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
/// The same request that waits for its client, as the poll of a whole server saw it.
fn seen_on_a_server(
    mut focus: SourceReadFocus,
    server: &SharedResourceIdentity,
) -> (SourceReadFocus, SourceReadExecutionScope) {
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait { request }) =
        &mut focus.prerequisite
    else {
        panic!("a request that waits for its client")
    };
    request.target = CollectionTarget::Shared(server.clone());
    request.partition = SourcePartition::InstanceLocal { member: Some(server.clone()), epoch: request.epoch.clone() };
    request.database_writable = None;
    request.original.scope = ActivityScopeBasis::InstanceMember;
    focus.target = request.target.clone();
    let context = super::profiles::request_context(request);
    let execution = SourceReadExecutionScope::from_context(focus.question, &context).unwrap();
    (focus, execution)
}
/// The selection a collector sends for a question, from the original evidence that raised it.
pub(super) fn source_read(question: SourceReadQuestion, subject: &CollectionSubject) -> CollectionSelection {
    let execution = |focus: &SourceReadFocus, context: &NativeReadContext| {
        SourceReadExecutionScope::from_context(focus.question, context).unwrap()
    };
    let (focus, execution) = match question {
        SourceReadQuestion::ReadableSecondaryRecovery => {
            return saved::secondary_recovery_question();
        }
        SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation) => return worker_request(subject).selection,
        SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory) => {
            return saved::compilation_history_question();
        }
        SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention) => {
            let (_, focus, execution) = saved::output_grant_question();
            match subject {
                CollectionSubject::Shared { resource } => seen_on_a_server(focus, resource),
                _ => (focus, execution),
            }
        }
        SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents) => {
            let (source, original, _) = saved::output_grant_question();
            let mut context = source.activity_read_context().unwrap();
            let CollectionTarget::Database(database) = &mut context.target else { panic!("a request's database") };
            // The answer comes from the database's own history, which outlives the process that served the request.
            database.incarnation = Some("controlled-logical-database".into());
            let prerequisite = SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedLogRateWait);
            let focus = SourceReadFocus { question, prerequisite, target: context.target.clone(), ..original };
            let execution = execution(&focus, &context);
            (focus, execution)
        }
        SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors) => {
            let (focus, context) = cleanup_focus();
            let execution = execution(&focus, &context);
            (focus, execution)
        }
        SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext) => {
            let (source, focus) = saved::relational_input_question();
            let context = source.source_read_context().unwrap();
            let execution = execution(&focus, &context);
            (focus, execution)
        }
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile) => {
            let (source, focus) = saved::execution_profile_question();
            let context = source.source_read_context().unwrap();
            let execution = execution(&focus, &context);
            (focus, execution)
        }
        SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions) => {
            // The plan that the same request asks for by its whole context, as a poll names it.
            let (source, original) = saved::relational_input_question();
            let context = source.source_read_context().unwrap();
            let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentRequestPlan { context: plan, .. }) =
                &original.prerequisite
            else {
                panic!("the plan of a request")
            };
            let statements = vec![held_by("56", plan.as_ref().into())];
            let prerequisite = SourceReadPrerequisite::Mssql(asked_after_answer(statements));
            let focus = SourceReadFocus { question, prerequisite, ..original };
            let execution = execution(&focus, &context);
            (focus, execution)
        }
        _ => panic!("a question of another engine"),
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
            record_selection(recorded::mssql_current_work_evidence_cases().remove(0).0)
        }
        RecipeSelector::Focused(FocusedRecipeKind::Blocking) => {
            record_selection(recorded::mssql_metadata_queue_evidence(MssqlMetadataQueueCase::RunningHolder).0)
        }
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(kind)) => match kind {
            Focused::PageWait => {
                let mut selection = recorded::page_wait_evidence_cases()
                    .into_iter()
                    .find_map(|(source, _)| source.diagnostic_focus().and_then(|focus| focus.activity_selection()))
                    .expect("recorded original page wait");
                let CollectionSelection::Snapshot { input: Some(SnapshotInput::Focused { focus, .. }), .. } =
                    &mut selection
                else {
                    panic!("a page wait selects its request")
                };
                let SnapshotSelectionFocus::Wait { focus: wait, .. } = focus else {
                    panic!("a page wait selects its request")
                };
                // The recorded one is a label. The reader looks for the statement that the server named.
                let statement = mssql_request_statement_identity("AABB", 0, -1, 5).unwrap();
                wait.participant_mut().original.statement_identity = Some(statement.clone());
                wait.participant_mut().statement_identity = Some(statement);
                selection
            }
            Focused::PageWaitTasks => {
                let (source, _) = saved::page_task_holders();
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
                    AskedRequests {
                        named: vec![ActivityRequestSelector {
                            key: focus.original.key.clone(),
                            statement_identity: focus.statement_identity.clone().unwrap(),
                        }],
                        left_out: 0,
                    },
                )
            }
            Focused::PageTaskHolders => record_selection(saved::page_task_holders().0),
            Focused::PageWaitWriters => record_selection(saved::page_writers().0),
            Focused::BlockingStatements => {
                let (source, _) = recorded::mssql_metadata_queue_evidence(MssqlMetadataQueueCase::RunningHolder);
                let Some(DiagnosticFocus::Blocking { focus, chain }) = source.diagnostic_focus() else {
                    panic!("a blocking receipt names its original participants")
                };
                DiagnosticFocus::own(crate::mssql::telemetry::MssqlDiagnosticFocus::BlockingStatements { focus, chain })
                    .activity_selection()
                    .unwrap()
            }
            Focused::RequestMemory => {
                session_wait_selection(saved::request_memory_wait(), MssqlDataset::CurrentRequestMemory)
            }
            Focused::CompilationAdmission => {
                session_wait_selection(saved::compiler_wait(), MssqlDataset::CompilerAdmission)
            }
            Focused::TableMemory => {
                let (source, _) = recorded::table_memory_evidence(TableMemoryCase::Exact);
                let MssqlFact::TableMemoryScope { target, .. } = sql_scope(&source) else { panic!("selected table") };
                binding::about::<TableMemory>((**target).clone())
            }
            Focused::FullTextPopulations => {
                let (source, _) = recorded::full_text_population_evidence(FullTextPopulationCase::Processing);
                let MssqlFact::FullTextPopulationsScope { target, .. } = sql_scope(&source) else {
                    panic!("selected full-text population")
                };
                binding::about::<FullTextPopulations>((**target).clone())
            }
            Focused::ColumnstoreRowgroups => {
                let (source, _) = recorded::columnstore_rowgroup_evidence(ColumnstoreRowgroupCase::States);
                let MssqlFact::ColumnstoreRowgroupsScope { target, .. } = sql_scope(&source) else {
                    panic!("selected columnstore rowgroups")
                };
                binding::about::<ColumnstoreRowgroups>((**target).clone())
            }
            Focused::CacheEntryMemory => {
                let (source, _) = saved::cache_entry_memory();
                let MssqlFact::CacheEntryMemoryScope { focus, .. } = sql_scope(&source) else {
                    panic!("selected cache entry")
                };
                binding::cache_entry_memory_selection(focus.clone())
            }
        },
        _ => panic!("undeclared SQL Server selector {selector:?}"),
    }
}
