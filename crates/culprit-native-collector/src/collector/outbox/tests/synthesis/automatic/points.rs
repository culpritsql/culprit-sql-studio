//! Real canonical capture/Ready/queue paths; controlled native bodies are not source-cost qualification.

use culprit_core::telemetry::{EngineSignal, PostgresDiagnosticSignal};
use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataWait;

use super::*;
use crate::capture_fixtures::commit_pipeline::CommitPipelineCase as Case;
use crate::capture_fixtures::commit_pipeline::commit_pipeline_fixture;
use culprit_model::{
    error_detail::{CollectionStop, DeliveryProblem},
    limits::OperationGuard,
    plan::digest,
    time::{SourceContinuity, canonical_time},
};
use culprit_portable_roster::engine_ids;
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::{
    ActivityCondition, CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, DiagnosticCaptureRef,
    DiagnosticEvidenceRef, OutboxCaptureState, SourcePartition, SourceReadHeader, SourceShutdown,
    collector_fleet::ActivityPolicy,
};

async fn originals(outbox: &mut Outbox, case: Case) -> Vec<CollectionManifest> {
    let mut manifests = Vec::new();
    for fixture in commit_pipeline_fixture(case).originals {
        manifests.push(Box::pin(captured_fixture(outbox, fixture.source, fixture.records)).await);
    }
    manifests
}
async fn settle(outbox: &Outbox, observer: &AutomaticSynthesis, count: usize) {
    for _ in 0..count {
        assert!(matches!(turn(outbox, observer).await, SynthesisTurn::Committed { .. }));
    }
}

#[tokio::test]
async fn context_selection_refuses_the_excluded_original_before_pure_analysis() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap());
    let observer = AutomaticSynthesis::new_in(
        Arc::new(QueueAnalysis { seen: seen.clone(), cancel: None }),
        CompletedCaptureBudget::default(),
        roster,
    )
    .unwrap();
    install(&mut outbox, &observer).await;
    let original_fixture = commit_pipeline_fixture(Case::Exact).originals.remove(0);
    let manifest = captured_fixture(&mut outbox, original_fixture.source, original_fixture.records).await;

    let expected = original(&root, &manifest);
    let SynthesisTurn::Failed { primary, code, .. } = turn(&outbox, &observer).await else {
        panic!("expected an excluded original to stop automatic synthesis");
    };
    assert_eq!(primary, expected);
    assert_eq!(code, culprit_model::ErrorCode::InvalidInput);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn log_context_uses_all_four_exact_original_endpoints_without_acquiring_a_native_source() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = AutomaticSynthesis::new_in(
        Arc::new(QueueAnalysis { seen: seen.clone(), cancel: None }),
        CompletedCaptureBudget::default(),
        Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    install(&mut outbox, &observer).await;
    let manifests = originals(&mut outbox, Case::Exact).await;
    let expected = manifests[1..].iter().map(|manifest| original(&root, manifest)).collect::<Vec<_>>();
    settle(&outbox, &observer, manifests.len()).await;
    {
        let observed = seen.lock().unwrap();
        let primary = observed.iter().find(|seen| seen.primary.capture == manifests[0].capture).unwrap();
        assert_eq!(primary.context.len(), 4);
        assert!(expected.iter().all(|capture| primary.context.contains(capture)));
        assert!(
            primary.issues.contains(&SynthesisContextIssue::IndependentPointRole),
            "catalog file allocation retains its independently unknown native role"
        );
        assert!(!primary.issues.contains(&SynthesisContextIssue::PointNotRetainedNearObservation));
    }
    assert_eq!(outbox.status(20, None).await.unwrap().source_debts, 0);
}

#[tokio::test]
async fn partial_originals_remain_explicit_and_changed_transaction_role_does_not_discard_file_context() {
    for case in [Case::Partial, Case::UnknownRole, Case::ChangedRole] {
        let temporary = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temporary);
        let seen = Arc::new(Mutex::new(vec![]));
        let observer = automatic(seen.clone(), None);
        install(&mut outbox, &observer).await;
        let manifests = originals(&mut outbox, case).await;
        settle(&outbox, &observer, manifests.len()).await;
        let observed = seen.lock().unwrap();
        let selected = observed.iter().find(|seen| seen.primary.capture == manifests[0].capture).unwrap();
        assert!(selected.context.contains(&original(&root, &manifests[3])), "{case:?}");
        assert!(selected.context.contains(&original(&root, &manifests[4])), "{case:?}");
        if case == Case::Partial {
            assert!(selected.context.contains(&original(&root, &manifests[2])));
            assert!(
                manifests[2]
                    .description
                    .as_ref()
                    .unwrap()
                    .observation
                    .snapshot()
                    .unwrap()
                    .sources
                    .iter()
                    .any(|source| source.state == culprit_model::SourceState::Partial)
            );
        } else {
            assert!(!selected.context.contains(&original(&root, &manifests[2])), "{case:?}");
            assert!(selected.issues.contains(&SynthesisContextIssue::IndependentPointRole));
        }
    }
}

#[tokio::test]
async fn foreign_member_restart_and_stale_points_are_not_substituted_by_route_name() {
    for case in [Case::ForeignMember, Case::Restart] {
        let temporary = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temporary);
        let seen = Arc::new(Mutex::new(vec![]));
        let observer = automatic(seen.clone(), None);
        install(&mut outbox, &observer).await;
        let manifests = originals(&mut outbox, case).await;
        settle(&outbox, &observer, manifests.len()).await;
        let observed = seen.lock().unwrap();
        let selected = observed.iter().find(|seen| seen.primary.capture == manifests[0].capture).unwrap();
        for changed in [&manifests[2], &manifests[4]] {
            assert!(!selected.context.contains(&original(&root, changed)), "{case:?}");
        }
    }
    let temporary = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let mut fixtures = commit_pipeline_fixture(Case::Exact).originals;
    let original = fixtures.remove(0);
    let mut point = fixtures.remove(0);
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::LocalResource { .. }), .. } =
        &mut point.source.observation
    else {
        panic!()
    };
    snapshot.observed_from = "2020-01-01T11:50:00Z".into();
    snapshot.observed_until = snapshot.observed_from.clone();
    captured_fixture(&mut outbox, point.source, point.records).await;
    let primary = captured_fixture(&mut outbox, original.source, original.records).await;
    settle(&outbox, &observer, 2).await;
    let observed = seen.lock().unwrap();
    let selected = observed.iter().find(|seen| seen.primary.capture == primary.capture).unwrap();
    assert!(selected.context.is_empty());
    assert!(selected.issues.contains(&SynthesisContextIssue::PointOutsideObservationWindow));
}

#[tokio::test]
async fn equal_native_clock_alternatives_are_ambiguous_and_not_two_distinct_measurements() {
    let temporary = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let mut fixtures = commit_pipeline_fixture(Case::Exact).originals;
    let original = fixtures.remove(0);
    let point = fixtures.remove(0);
    for _ in 0..2 {
        captured_fixture(&mut outbox, point.source.clone(), point.records.clone()).await;
    }
    let primary = captured_fixture(&mut outbox, original.source, original.records).await;
    settle(&outbox, &observer, 3).await;
    let observed = seen.lock().unwrap();
    let selected = observed.iter().find(|seen| seen.primary.capture == primary.capture).unwrap();
    assert!(selected.context.is_empty());
    assert!(selected.issues.contains(&SynthesisContextIssue::AmbiguousPointContext));
}

#[tokio::test]
async fn cancelled_plan_replays_the_exact_point_refs_after_restart() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let budget = CompletedCaptureBudget { timeout: std::time::Duration::from_secs(300), ..Default::default() };
    let cancellation = Arc::new(Mutex::new(None));
    let observer = AutomaticSynthesis::new(
        Arc::new(QueueAnalysis { seen: seen.clone(), cancel: Some(cancellation.clone()) }),
        budget,
    )
    .unwrap();
    let owner = OperationGuard::new(budget.timeout).unwrap();
    outbox.register_automatic_synthesis(&observer, owner.handle(), ()).await.unwrap();
    let manifests = originals(&mut outbox, Case::Exact).await;
    let cancelling_owner = OperationGuard::new(budget.timeout).unwrap();
    let operation = cancelling_owner.handle();
    *cancellation.lock().unwrap() = Some(cancelling_owner);
    let error = outbox.delivery().synthesize_pending(&observer, operation, ()).await.unwrap_err();
    assert_eq!(error.detail, CollectionStop::Cancelled.error().detail);
    let expected = seen.lock().unwrap()[0].context.clone();
    assert_eq!(expected.len(), 4);
    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    outbox.register_automatic_synthesis(&observer, owner.handle(), ()).await.unwrap();
    let replayed = outbox.delivery().synthesize_pending(&observer, owner.handle(), ()).await.unwrap();
    assert!(matches!(replayed, SynthesisTurn::Committed { .. }));
    assert_eq!(seen.lock().unwrap()[1].context, expected);
    assert_eq!(seen.lock().unwrap()[1].primary.capture, manifests[0].capture);
}

#[tokio::test]
async fn a_foreign_canonical_point_inserted_into_a_frozen_plan_is_refused_before_analysis() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let budget = CompletedCaptureBudget { timeout: std::time::Duration::from_secs(300), ..Default::default() };
    let cancellation = Arc::new(Mutex::new(None));
    let observer = AutomaticSynthesis::new(
        Arc::new(QueueAnalysis { seen: seen.clone(), cancel: Some(cancellation.clone()) }),
        budget,
    )
    .unwrap();
    let owner = OperationGuard::new(budget.timeout).unwrap();
    outbox.register_automatic_synthesis(&observer, owner.handle(), ()).await.unwrap();
    let manifests = originals(&mut outbox, Case::Exact).await;
    let cancelling_owner = OperationGuard::new(budget.timeout).unwrap();
    let operation = cancelling_owner.handle();
    *cancellation.lock().unwrap() = Some(cancelling_owner);
    let error = outbox.delivery().synthesize_pending(&observer, operation, ()).await.unwrap_err();
    assert_eq!(error.detail, CollectionStop::Cancelled.error().detail);
    let foreign = commit_pipeline_fixture(Case::ForeignMember).originals.remove(2);
    let foreign = captured_fixture(&mut outbox, foreign.source, foreign.records).await;
    let reference = original(&root, &foreign);
    let primary_id = manifests[0].capture.observation_id.clone();
    outbox
        .files
        .run(move || {
            move |files| {
                let encoded: String = files
                    .journal
                    .test_conn()
                    .query_row("SELECT plan_json FROM synthesis_jobs WHERE primary_id=?1", [&primary_id], |row| {
                        row.get(0)
                    })
                    .unwrap();
                let mut plan: serde_json::Value = serde_json::from_str(&encoded).unwrap();
                let before: DiagnosticCaptureRef = serde_json::from_value(plan["context"][0].clone()).unwrap();
                let previous = before.key().unwrap();
                let next = reference.key().unwrap();
                plan["context"][0] = serde_json::to_value(reference).unwrap();
                for binding in plan["points"].as_array_mut().unwrap() {
                    if binding["point"].as_str() == Some(&previous) {
                        binding["point"] = serde_json::Value::String(next.clone());
                    }
                }
                files
                    .journal
                    .test_conn()
                    .execute(
                        "UPDATE synthesis_jobs SET plan_json=?1 WHERE primary_id=?2",
                        rusqlite::params![serde_json::to_string(&plan).unwrap(), primary_id],
                    )
                    .unwrap();
                Ok(())
            }
        })
        .await
        .unwrap();
    let replayed = outbox.delivery().synthesize_pending(&observer, owner.handle(), ()).await.unwrap();
    assert!(matches!(replayed, SynthesisTurn::Failed { .. }));
    assert_eq!(seen.lock().unwrap().len(), 1, "authentic foreign rows cannot repair the original native owner");
}

#[tokio::test]
async fn later_retained_points_do_not_rewrite_an_already_frozen_missing_context() {
    let temporary = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let cancellation =
        Arc::new(Mutex::new(Some(OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap())));
    let observer = automatic(seen.clone(), Some(cancellation.clone()));
    install(&mut outbox, &observer).await;
    let mut fixtures = commit_pipeline_fixture(Case::Exact).originals;
    let primary = fixtures.remove(0);
    captured_fixture(&mut outbox, primary.source, primary.records).await;
    let operation = cancellation.lock().unwrap().as_ref().unwrap().handle();
    assert!(outbox.delivery().synthesize_pending(&observer, operation, ()).await.is_err());
    for point in fixtures {
        captured_fixture(&mut outbox, point.source, point.records).await;
    }
    assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    let observed = seen.lock().unwrap();
    assert!(observed[0].context.is_empty());
    assert!(observed[1].context.is_empty());
    assert_eq!(observed[0].issues, observed[1].issues);
    assert!(observed[1].issues.contains(&SynthesisContextIssue::PointNotRetainedNearObservation));
}

#[tokio::test]
async fn one_database_keeps_a_bounded_number_of_native_point_kinds_and_their_pins() {
    let temporary = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temporary);
    let observer = automatic(Arc::new(Mutex::new(vec![])), None);
    install(&mut outbox, &observer).await;
    let point = commit_pipeline_fixture(Case::Exact).originals.remove(1);
    let cap = u32::try_from(crate::collector::synthesis::MAX_SYNTHESIS_RETAINED_KINDS).unwrap();
    assert_eq!(cap, 64);
    for index in 0..=cap {
        let mut source = point.source.clone();
        source.source = format!("controlled-commit-context-{index}");
        captured_fixture(&mut outbox, source, point.records.clone()).await;
    }
    let (heads, pins, jobs): (u32, u32, u32) = outbox.files.run(|| |files| {
        Ok(files.journal.test_conn().query_row("SELECT (SELECT count(*) FROM synthesis_context_heads),(SELECT count(*) FROM diagnostic_pins WHERE owner LIKE 'synthesis:context-head:%'),(SELECT count(*) FROM synthesis_jobs)", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).unwrap())
    }).await.unwrap();
    assert_eq!((heads, pins), (cap, cap));
    assert_eq!(jobs, cap + 1, "head retirement never discards pending original work");
}

#[tokio::test]
async fn a_route_without_a_qualified_native_database_epoch_retains_no_cross_capture_point_context() {
    let temporary = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let mut manifests = Vec::new();
    for mut fixture in commit_pipeline_fixture(Case::Exact).originals {
        let CollectionTarget::Database(database) = &mut fixture.source.target else { panic!() };
        database.incarnation = None;
        if let SourceObservation::Activity { snapshot: header, .. } = &mut fixture.source.observation {
            // A genuine unresolved original can retain its rows with a partial scope; it cannot lend
            // independent points a missing native recovery/process generation through the route name.
            header.epoch = None;
            header.coverage.state = culprit_model::SourceState::Partial;
            header.coverage.complete_scope = false;
            let SourcePartition::InstanceLocal { epoch, .. } = &mut fixture.source.partition else { panic!() };
            *epoch = None;
        }
        manifests.push(captured_fixture(&mut outbox, fixture.source, fixture.records).await);
    }
    settle(&outbox, &observer, manifests.len()).await;
    let observed = seen.lock().unwrap();
    let primary = observed.iter().find(|seen| seen.primary.capture == manifests[0].capture).unwrap();
    assert!(primary.context.is_empty());
    assert!(primary.issues.contains(&SynthesisContextIssue::UnqualifiedPointScope));
}

async fn metadata_point(
    outbox: &mut Outbox,
    root: &Path,
    original_case: crate::capture_fixtures::transaction_metadata::TransactionMetadataOriginal,
    mut source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
) -> CollectionManifest {
    let basis =
        captured_fixture(outbox, original_case.source.clone(), vec![original_case.original.record.clone()]).await;
    let captured = original(root, &basis);
    let actor = match &original_case.original.record {
        TelemetryRecord::Activity(actor) => actor.as_ref(),
        _ => panic!(),
    };
    let exported = ExportedRecord::new(&original_case.source, &basis.capture, actor.clone().into()).unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(&original_case.source, &captured.manifest_sha256, &exported, 0).unwrap();
    let mechanism =
        actor.wait.as_ref().and_then(|wait| wait.class).and_then(TransactionMetadataWait::from_class).unwrap();
    let episode = DiagnosticEpisode::start(
        original_case.source.diagnostic_scope().unwrap(),
        DiagnosticSignal::Engine(EngineSignal::Postgres(PostgresDiagnosticSignal::TransactionMetadataWait {
            key: actor.key.clone(),
            statement_identity: actor.statement_identity.clone(),
            mechanism,
        })),
        culprit_model::UtcInstant::parse(&original_case.source.observation.activity().unwrap().at).unwrap(),
        reference,
    )
    .unwrap();
    let focus = episode
        .source_read_focus(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))
        .unwrap()
        .unwrap();
    let SourceObservation::Snapshot {
        header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { focus_key, execution, .. })),
        ..
    } = &mut source.observation
    else {
        panic!()
    };
    *focus_key = focus.key().unwrap();
    let execution = SourceReadExecutionScope::from_context(focus.question, execution).unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: CollectionBudget::default(),
    };
    let mut lease = outbox.reserve("fixture", &request).await.unwrap();
    let mut files =
        crate::collector::record_verification::create(lease.directory(), request, lease.identity().clone(), None)
            .unwrap();
    lease.source_started().await.unwrap();
    files.describe(source).unwrap();
    files.write_stream(0, &rows).unwrap();
    files.confirm_source(SourceCompletion::Verified).unwrap();
    lease.source_closed(SourceShutdown::Quiescent).await.unwrap();
    let manifest = files.finish(0).unwrap();
    lease.finish().await.unwrap();
    manifest
}
#[tokio::test]
async fn transaction_metadata_reuses_retained_point_heads_and_frozen_eof_context_without_new_source_work() {
    use crate::capture_fixtures::transaction_metadata::TransactionMetadataSlruCase;
    use crate::capture_fixtures::transaction_metadata::transaction_metadata_original;
    use crate::capture_fixtures::transaction_metadata::transaction_metadata_slru_original;
    use crate::capture_fixtures::transaction_metadata::transaction_metadata_slru_pair;
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let current = transaction_metadata_original(TransactionMetadataWait::Subtransaction);
    let [before, after] =
        transaction_metadata_slru_pair(&current.focus, &current.execution, TransactionMetadataSlruCase::Continued);
    let earlier = metadata_point(&mut outbox, &root, transaction_metadata_slru_original(), before.0, before.1).await;
    let current = metadata_point(&mut outbox, &root, current, after.0, after.1).await;
    settle(&outbox, &observer, 4).await;
    {
        let recorded = seen.lock().unwrap();
        let current_plan = recorded.iter().find(|entry| entry.primary.capture == current.capture).unwrap();
        assert!(current_plan.context.contains(&original(&root, &earlier)));
        assert!(
            !current_plan.context.contains(&original(&root, &current)),
            "current point cannot select itself or hide the adjacent endpoint"
        );
        assert!(current_plan.primary_rows > 0);
    }
    assert_eq!(outbox.status(20, None).await.unwrap().source_debts, 0);
}
#[tokio::test]
async fn unrelated_commit_wait_does_not_import_transaction_metadata_actor_or_xmin_context() {
    use crate::capture_fixtures::transaction_metadata::TransactionMetadataSlruCase;
    use crate::capture_fixtures::transaction_metadata::transaction_metadata_original;
    use crate::capture_fixtures::transaction_metadata::transaction_metadata_slru_pair;
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let metadata = transaction_metadata_original(TransactionMetadataWait::Subtransaction);
    let [_, point] =
        transaction_metadata_slru_pair(&metadata.focus, &metadata.execution, TransactionMetadataSlruCase::Continued);
    let point = metadata_point(&mut outbox, &root, metadata, point.0, point.1).await;
    let commit = commit_pipeline_fixture(Case::Exact).originals.remove(0);
    let commit = captured_fixture(&mut outbox, commit.source, commit.records).await;
    settle(&outbox, &observer, 3).await;
    let observed = seen.lock().unwrap();
    let selected = observed.iter().find(|entry| entry.primary.capture == commit.capture).unwrap();
    assert!(
        !selected.context.contains(&original(&root, &point)),
        "shared counters are not an unrelated commit diagnosis's actor roster"
    );
}

#[tokio::test]
async fn worker_admits_the_authenticated_catalog_rows_before_calling_the_analyzer() {
    use crate::capture_fixtures::mssql_schema_catalogs::MssqlSchemaCatalogCase;
    use crate::capture_fixtures::mssql_schema_catalogs::mssql_schema_catalog_evidence;
    use culprit_model::DatabaseIdentity;

    let full = culprit_portable_roster::builtin_roster;
    for (foreign, roster) in [
        (true, full()),
        (true, culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap()),
        (true, culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
        (false, full()),
        (false, culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
    ] {
        let temporary = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temporary);
        let (source, rows) = mssql_schema_catalog_evidence(MssqlSchemaCatalogCase::Exact)
            .into_iter()
            .find(|(source, _)| source.observation.snapshot().unwrap().dataset == SnapshotDataset::CheckConstraints)
            .unwrap();
        let owner = source.target.engine();
        let roster = Arc::new(roster);
        let seen = Arc::new(Mutex::new(vec![]));
        let worker = AutomaticSynthesis::new_in(
            Arc::new(QueueAnalysis { seen: seen.clone(), cancel: None }),
            CompletedCaptureBudget::default(),
            roster.clone(),
        )
        .unwrap();
        install(&mut outbox, &worker).await;
        let mut manifest = captured_fixture(&mut outbox, source, rows).await;
        assert_eq!(manifest.status, CollectionStatus::Complete);
        if foreign {
            // Manufacture contradictory stored evidence after the checked writer has completed.
            let source = manifest.description.as_mut().unwrap();
            source.target =
                DatabaseIdentity::server(engine_ids::POSTGRES, "orders", "orders.example.test", 5432, None).into();
            source.partition = SourcePartition::Target;
            let path = root.join("captures").join(&manifest.capture.observation_id).join("manifest.json");
            fs::write(path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        }
        match turn(&outbox, &worker).await {
            SynthesisTurn::Failed { code, .. } if foreign => {
                assert_eq!(code, DeliveryProblem::Integrity.error().code);
                assert!(seen.lock().unwrap().is_empty());
                let entry = outbox
                    .status(10, None)
                    .await
                    .unwrap()
                    .entries
                    .into_iter()
                    .find(|entry| entry.capture == manifest.capture)
                    .unwrap();
                assert_eq!(
                    entry.quarantine_rule.map(|rule| rule.to_string()).as_deref(),
                    Some("telemetry.export.owner_matches_capture")
                );
            }
            SynthesisTurn::Failed { code, .. } if roster.resolve(&owner).is_err() => {
                assert_eq!(code, roster.require(&owner).unwrap_err().code);
                assert!(seen.lock().unwrap().is_empty());
            }
            SynthesisTurn::Committed { .. } if !foreign => {
                assert_eq!(seen.lock().unwrap()[0].primary_rows, 1);
            }
            turn => panic!("unexpected worker decision: {turn:?}"),
        }
    }
}

#[tokio::test]
async fn narrowed_worker_cannot_retire_the_installed_full_roster_job() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let analyzer = Arc::new(QueueAnalysis { seen: seen.clone(), cancel: None });
    let budget = CompletedCaptureBudget::default();
    let full =
        AutomaticSynthesis::new_in(analyzer.clone(), budget, Arc::new(culprit_portable_roster::builtin_roster()))
            .unwrap();
    let narrow = AutomaticSynthesis::new_in(
        analyzer,
        budget,
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
    )
    .unwrap();
    install(&mut outbox, &full).await;
    let original_fixture = commit_pipeline_fixture(Case::Exact).originals.remove(0);
    let manifest = captured_fixture(&mut outbox, original_fixture.source, original_fixture.records).await;
    let expected = original(&root, &manifest);
    let queued = counts(&outbox).await;
    assert_eq!(queued, (1, 0, 0, 1));
    assert!(matches!(
        turn(&outbox, &narrow).await,
        SynthesisTurn::Deferred { reason: SynthesisDeferral::PolicyMismatch }
    ));
    assert_ne!(narrow.registration().key().unwrap(), full.registration().key().unwrap());
    assert_eq!(counts(&outbox).await, queued);
    assert!(seen.lock().unwrap().is_empty());

    drop(outbox);
    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &root).unwrap();
    let owner = OperationGuard::new(budget.timeout).unwrap();
    let error = outbox.register_automatic_synthesis(&narrow, owner.handle(), ()).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Conflict)));
    assert_eq!(counts(&outbox).await, queued);
    install(&mut outbox, &full).await;
    let SynthesisTurn::Committed { primary, queue_retired: true, .. } = turn(&outbox, &full).await else {
        panic!("full worker should still own its original");
    };
    assert_eq!(primary, expected);
    assert!(matches!(turn(&outbox, &full).await, SynthesisTurn::Idle));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn frozen_points_check_role_and_owner_binding_before_disclosing_membership() {
    use crate::capture_fixtures::query_cohorts::QueryCohortCase;

    for (point_role, wrong_target) in [(false, false), (true, true), (true, false)] {
        for excluded in [false, true] {
            let temporary = tempfile::tempdir().unwrap();
            let (root, mut outbox) = box_at(&temporary);
            let roster = Arc::new(if excluded {
                culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()
            } else {
                culprit_portable_roster::builtin_roster()
            });
            let seen = Arc::new(Mutex::new(vec![]));
            let worker = AutomaticSynthesis::new_in(
                Arc::new(QueueAnalysis { seen: seen.clone(), cancel: None }),
                CompletedCaptureBudget::default(),
                roster.clone(),
            )
            .unwrap();
            install(&mut outbox, &worker).await;
            let mut fixtures =
                commit_pipeline_fixture(if wrong_target { Case::ForeignMember } else { Case::Exact }).originals;
            let primary = fixtures.remove(0);
            let engine = primary.source.target.engine();
            let primary = captured_fixture(&mut outbox, primary.source, primary.records).await;
            let (source, rows) = if point_role {
                let point = fixtures.remove(usize::from(wrong_target));
                (point.source, point.records)
            } else {
                crate::capture_fixtures::query_cohorts::query_cohort_evidence(QueryCohortCase::PlanVariation)
            };
            let point = captured_fixture(&mut outbox, source, rows).await;
            let primary = original(&root, &primary);
            let reference = original(&root, &point);
            let row = anchor_row(&outbox, &primary).await;
            let plan = serde_json::json!({
                "context": [reference], "catalogs": [], "points": [point_binding(&primary, &reference, &row)], "issues": [],
                "recorded_at": canonical_time("2020-01-01T12:00:00Z").unwrap(),
            });
            let primary_id = primary.capture.observation_id.clone();
            outbox
                .files
                .run(move || {
                    move |files| {
                        assert_eq!(
                            files
                                .journal
                                .test_conn()
                                .execute(
                                    "UPDATE synthesis_jobs SET plan_json=?1 WHERE primary_id=?2",
                                    rusqlite::params![plan.to_string(), primary_id],
                                )
                                .unwrap(),
                            1
                        );
                        Ok(())
                    }
                })
                .await
                .unwrap();
            let result = turn(&outbox, &worker).await;
            if !point_role || wrong_target || excluded {
                let SynthesisTurn::Failed { code, primary: selected, .. } = result else {
                    panic!("expected a refusal: {result:?}")
                };
                let expected = if point_role && !wrong_target {
                    roster.require(&engine).unwrap_err().code
                } else {
                    DeliveryProblem::Integrity.error().code
                };
                assert_eq!((code, selected), (expected, primary));
                assert!(seen.lock().unwrap().is_empty());
            } else {
                assert!(matches!(result, SynthesisTurn::Committed { .. }));
                assert_eq!(seen.lock().unwrap()[0].context, [reference]);
            }
        }
    }
}

async fn anchor_row(outbox: &Outbox, anchor: &DiagnosticCaptureRef) -> DiagnosticEvidenceRef {
    let request = selected(anchor.clone(), vec![]);
    let operation = OperationGuard::new(request.budget.timeout).unwrap();
    outbox
        .delivery()
        .with_synthesis_inputs(request, operation.handle(), (), |input| input.primary().reference(0))
        .await
        .unwrap()
}

fn point_binding(
    anchor: &DiagnosticCaptureRef,
    point: &DiagnosticCaptureRef,
    row: &DiagnosticEvidenceRef,
) -> serde_json::Value {
    serde_json::json!({
        "point": point.key().unwrap(), "anchor": anchor,
        "witness": { "purpose": "commit-wait", "row": row }
    })
}

#[tokio::test]
async fn ordinary_waiter_has_no_frozen_commit_witness() {
    let mut full_error = None;
    for exclude in [false, true] {
        let temporary = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temporary);
        let roster = Arc::new(if exclude {
            culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()
        } else {
            culprit_portable_roster::builtin_roster()
        });
        let seen = Arc::new(Mutex::new(vec![]));
        let cancellation = Arc::new(Mutex::new(None));
        let budget = CompletedCaptureBudget::default();
        let observer = AutomaticSynthesis::new_in(
            Arc::new(QueueAnalysis { seen: seen.clone(), cancel: Some(cancellation.clone()) }),
            budget,
            roster,
        )
        .unwrap();
        install(&mut outbox, &observer).await;
        let mut originals = commit_pipeline_fixture(Case::Exact).originals;
        let mut activity = originals.remove(0);
        let mut waits = 0;
        for record in &mut activity.records {
            if let TelemetryRecord::Activity(observation) = record
                && let Some(wait) = &mut observation.wait
            {
                wait.class = None;
                wait.native_type = Some("ordinary-wait".into());
                waits += 1;
            }
        }
        assert!(waits > 0);
        let primary = captured_fixture(&mut outbox, activity.source, activity.records).await;
        let point = originals.remove(0);
        let point = captured_fixture(&mut outbox, point.source, point.records).await;
        let anchor = original(&root, &primary);
        let point = original(&root, &point);
        let primary_id = anchor.capture.observation_id.clone();
        if !exclude {
            let owner = OperationGuard::new(budget.timeout).unwrap();
            let handle = owner.handle();
            *cancellation.lock().unwrap() = Some(owner);
            let error = outbox.delivery().synthesize_pending(&observer, handle, ()).await.unwrap_err();
            assert_eq!(error.detail, CollectionStop::Cancelled.error().detail);
            let id = primary_id.clone();
            outbox
                .files
                .run(move || {
                    move |files| {
                        let plan: String = files
                            .journal
                            .test_conn()
                            .query_row("SELECT plan_json FROM synthesis_jobs WHERE primary_id=?1", [&id], |row| {
                                row.get(0)
                            })
                            .unwrap();
                        let plan: serde_json::Value = serde_json::from_str(&plan).unwrap();
                        assert!(plan["points"].as_array().unwrap().is_empty());
                        Ok(())
                    }
                })
                .await
                .unwrap();
        }
        seen.lock().unwrap().clear();
        let plan = serde_json::json!({
            "context": [point], "catalogs": [], "points": [{ "point": point.key().unwrap(), "anchor": anchor }],
            "issues": [], "recorded_at": canonical_time("2020-01-01T12:00:00Z").unwrap(),
        });
        outbox
            .files
            .run(move || {
                move |files| {
                    assert_eq!(
                        files
                            .journal
                            .test_conn()
                            .execute(
                                "UPDATE synthesis_jobs SET plan_json=?1 WHERE primary_id=?2",
                                rusqlite::params![plan.to_string(), primary_id],
                            )
                            .unwrap(),
                        1
                    );
                    Ok(())
                }
            })
            .await
            .unwrap();
        let operation = OperationGuard::new(budget.timeout).unwrap();
        let error = outbox.delivery().synthesize_pending(&observer, operation.handle(), ()).await.unwrap_err();
        assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
        let wire = serde_json::to_value(error).unwrap();
        if let Some(full) = &full_error {
            assert_eq!(full, &wire);
        } else {
            full_error = Some(wire);
        }
        assert!(seen.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn frozen_plan_checks_the_later_eof_before_disclosing_the_first_owner() {
    let saved = corrupt_frozen_plan(None).await;
    assert_eq!(saved, DeliveryProblem::Integrity.error().code);
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    assert_eq!(corrupt_frozen_plan(Some(Arc::new(roster))).await, saved);
}

async fn corrupt_frozen_plan(roster: Option<Arc<culprit_model::Roster>>) -> culprit_model::ErrorCode {
    use crate::capture_fixtures::query_cohorts::QueryCohortCase;
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let budget = CompletedCaptureBudget { timeout: std::time::Duration::from_secs(60), ..Default::default() };
    let analyzer = Arc::new(QueueAnalysis { seen: seen.clone(), cancel: None });
    let observer = match roster {
        Some(roster) => AutomaticSynthesis::new_in(analyzer, budget, roster),
        None => AutomaticSynthesis::new(analyzer, budget),
    }
    .unwrap();
    install(&mut outbox, &observer).await;
    let mut fixtures = commit_pipeline_fixture(Case::Exact).originals;
    let first = fixtures.remove(0);
    let primary = captured_fixture(&mut outbox, first.source, first.records).await;
    let (source, rows) = crate::capture_fixtures::query_cohorts::query_cohort_evidence(QueryCohortCase::PlanVariation);
    let excluded = captured_fixture(&mut outbox, source, rows).await;
    let second = fixtures.remove(0);
    let corrupt = captured_fixture(&mut outbox, second.source, second.records).await;
    let references = vec![original(&root, &excluded), original(&root, &corrupt)];
    let primary_ref = original(&root, &primary);
    let row = anchor_row(&outbox, &primary_ref).await;
    let plan = serde_json::json!({
        "context": references, "catalogs": [],
        "points": [point_binding(&primary_ref, &references[0], &row), point_binding(&primary_ref, &references[1], &row)],
        "issues": [],
        "recorded_at": canonical_time("2020-01-01T12:00:00Z").unwrap(),
    });
    let primary_id = primary_ref.capture.observation_id.clone();
    outbox
        .files
        .run(move || {
            move |files| {
                assert_eq!(
                    files
                        .journal
                        .test_conn()
                        .execute(
                            "UPDATE synthesis_jobs SET plan_json=?1 WHERE primary_id=?2",
                            rusqlite::params![plan.to_string(), primary_id],
                        )
                        .unwrap(),
                    1
                );
                Ok(())
            }
        })
        .await
        .unwrap();
    let file = corrupt.files.iter().find(|file| file.rows > 0).unwrap();
    let path = root.join("captures").join(&corrupt.capture.observation_id).join(&file.file);
    let mut bytes = fs::read(&path).unwrap();
    bytes.pop().unwrap();
    fs::write(&path, bytes).unwrap();

    let SynthesisTurn::Failed { primary, code, .. } = turn(&outbox, &observer).await else {
        panic!("corrupt replay must fail");
    };
    assert_eq!(primary, primary_ref);
    // The first point has the wrong family. Its rejection must not hide the later EOF fault.
    let status = outbox.status(10, None).await.unwrap();
    assert!(
        status
            .entries
            .iter()
            .any(|entry| { entry.capture == corrupt.capture && entry.state == OutboxCaptureState::Quarantined })
    );
    assert!(seen.lock().unwrap().is_empty());
    code
}

#[tokio::test]
async fn fresh_context_checks_verified_row_links_before_disclosing_the_primary_owner() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let budget = CompletedCaptureBudget::default();
    let observer = AutomaticSynthesis::new_in(
        Arc::new(QueueAnalysis { seen: seen.clone(), cancel: None }),
        budget,
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
    )
    .unwrap();
    install(&mut outbox, &observer).await;
    let (source, rows) = crate::capture_fixtures::activity::activity_evidence_cases().remove(0);
    let original_capture = captured_fixture(&mut outbox, source.clone(), rows).await;
    let parent = original(&root, &original_capture);
    let operation = OperationGuard::new(budget.timeout).unwrap();
    let (mut absent, key) = outbox
        .delivery()
        .with_synthesis_inputs(selected(parent.clone(), vec![]), operation.handle(), (), |input| {
            let capture = input.primary();
            let TelemetryRecord::Activity(observation) = &capture.records()[0].record else {
                panic!("expected activity")
            };
            Ok((capture.reference(0)?, observation.key.clone()))
        })
        .await
        .unwrap();
    absent.row_ordinal = 100;
    assert!(absent.is_valid());
    let episode = DiagnosticEpisode::start(
        source.diagnostic_scope().unwrap(),
        DiagnosticSignal::Activity {
            key,
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        culprit_model::UtcInstant::parse(&source.observation.activity().unwrap().at).unwrap(),
        absent,
    )
    .unwrap();
    let at = "2020-01-01T12:01:00Z";
    let revision = DiagnosticRevision::between(None, episode, at).unwrap().unwrap();
    assert!(matches!(
        turn(&outbox, &observer).await,
        SynthesisTurn::Failed { code: culprit_model::ErrorCode::InvalidInput, .. }
    ));

    let step = digest(b"synthetic missing original row");
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::Diagnostics {
            parent: parent.clone(),
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            step_id: step.clone(),
        },
        budget: CollectionBudget::default(),
    };
    let mut checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: source.target.clone(),
        input: parent.clone(),
        part: 0,
        parts: 1,
        watch: None,
        ended: vec![],
        recorded: vec![],
        episodes: vec![revision.episode.clone()],
    };
    checkpoint.id = checkpoint.expected_id().unwrap();
    let source = CollectionDescription {
        target: source.target,
        partition: SourcePartition::Target,
        source: DIAGNOSTICS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
            refusals: Default::default(),
            parent,
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            step_id: step.clone(),
            analyzed_at: culprit_model::UtcInstant::parse(at).unwrap(),
            records: 1,
            checkpoint_records: 1,
            scope_bindings: [(revision.episode.scope.key().unwrap(), revision.episode.scope.clone())].into(),
        }),
    };
    let update = DiagnosticUpdate {
        step_id: step.clone(),
        analyzed_at: culprit_model::UtcInstant::parse(at).unwrap(),
        revisions: vec![revision.clone()],
        historical_episodes: vec![],
        checkpoint: DiagnosticCheckpoint {
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            target: checkpoint.target.clone(),
            input: checkpoint.input.clone(),
            watch: None,
            ended: vec![],
            recorded: vec![],
            episodes: checkpoint.episodes.clone(),
        },
    };
    let update_digest = culprit_protocol::capture_digest(&(
        &update.step_id,
        &update.checkpoint,
        &update.historical_episodes,
        &update.revisions,
    ))
    .unwrap();
    let controller = update.checkpoint.key().unwrap();
    let input_id = update.checkpoint.input.capture.observation_id.clone();
    let row = TelemetryRecord::Operational(culprit_core::Observation::sample(
        DIAGNOSTICS_SOURCE,
        revision.id.clone(),
        culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
    ));
    let capture = outbox
        .files
        .run(move || {
            move |files| {
                let reservation = files.reserve("fixture", &request)?;
                let identity = reservation.entry.identity.clone();
                // Simulate a retained diagnostic whose producer claimed an ordinal the original never had.
            // Keep the journal and canonical body consistent so the synthesis reader owns the refusal.
            files.journal.test_conn().execute(
                "INSERT INTO diagnostic_steps(observation_id,input_id,controller_key,expected_head,step_id,update_json,update_digest,result_json,archived) VALUES(?1,?2,?3,NULL,?4,?5,?6,NULL,0)",
                rusqlite::params![identity.observation_id,input_id,controller,step,serde_json::to_string(&update).unwrap(),update_digest],
            ).unwrap();
            let mut writer = crate::collector::record_verification::create(&reservation.directory, request, identity.clone(), None)?;
                writer.describe(source)?;
                writer.write_stream(0, &[row])?;
                writer.write_stream(1, &[TelemetryRecord::DiagnosticCheckpoint(checkpoint)])?;
                writer.confirm_source(SourceCompletion::Verified)?;
                assert_eq!(writer.finish(0)?.status, CollectionStatus::Complete);
                files.finish(reservation)?;
                Ok(identity)
            }
        })
        .await
        .unwrap();
    assert_eq!(outbox.verify(&capture.observation_id).await.unwrap().status, CollectionStatus::Complete);
    let SynthesisTurn::Failed { primary, code, .. } = turn(&outbox, &observer).await else {
        panic!("missing row must fail synthesis");
    };
    assert_eq!(primary.capture, capture);
    assert_eq!(code, DeliveryProblem::Integrity.error().code);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn refused_worker_does_not_restore_an_excluded_retention_head() {
    for exclude in [true, false] {
        let temporary = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temporary);
        let seen = Arc::new(Mutex::new(vec![]));
        let point = commit_pipeline_fixture(Case::Exact).originals.remove(1);
        let roster = if exclude {
            culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()
        } else {
            culprit_portable_roster::builtin_roster()
        };
        let owner = point.source.target.engine();
        let denial = roster.require(&owner).err().map(|error| error.code);
        let worker = AutomaticSynthesis::new_in(
            Arc::new(QueueAnalysis { seen: seen.clone(), cancel: None }),
            CompletedCaptureBudget::default(),
            Arc::new(roster),
        )
        .unwrap();
        install(&mut outbox, &worker).await;
        let point = captured_fixture(&mut outbox, point.source, point.records).await;
        let primary = original(&root, &point);
        outbox
            .files
            .run(|| {
                |files| {
                    assert_eq!(
                        files.journal.test_conn().execute("DELETE FROM synthesis_context_heads", []).unwrap(),
                        1
                    );
                    assert_eq!(
                        files
                            .journal
                            .test_conn()
                            .execute("DELETE FROM diagnostic_pins WHERE owner LIKE 'synthesis:context-head:%'", [])
                            .unwrap(),
                        1
                    );
                    Ok(())
                }
            })
            .await
            .unwrap();
        match turn(&outbox, &worker).await {
            SynthesisTurn::Failed { primary: selected, code, .. } if exclude => {
                assert_eq!(selected, primary);
                assert_eq!(Some(code), denial);
                assert!(seen.lock().unwrap().is_empty());
            }
            SynthesisTurn::Committed { primary: selected, queue_retired: true, .. } if !exclude => {
                assert_eq!(selected, primary);
                assert_eq!(seen.lock().unwrap().len(), 1);
            }
            turn => panic!("unexpected worker decision: {turn:?}"),
        }
        let retained: (u32, u32) = outbox.files.run(|| |files| {
            Ok(files.journal.test_conn().query_row(
                "SELECT (SELECT count(*) FROM synthesis_context_heads), (SELECT count(*) FROM diagnostic_pins WHERE owner LIKE 'synthesis:context-head:%')",
                [], |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap())
        }).await.unwrap();
        let expected = u32::from(!exclude);
        assert_eq!(retained, (expected, expected));
    }
}
