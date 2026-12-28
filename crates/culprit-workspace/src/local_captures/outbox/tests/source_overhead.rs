use super::*;
use crate::capture_fixtures::source_overhead::assert_native_source_overhead_summary;
use culprit_core::{HistoricalSourceOverhead, SourceAcquisitionSeal};
use culprit_model::{
    error::{ErrorDetail, Result},
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
    limits::OperationGuard,
};
use culprit_native_collector::collector::analytical::test_support::SourceAcquisitionCase;
use culprit_protocol::{CollectionBudget, CollectionSubject};
async fn analyze(reader: &OutboxCaptureReader, connection: &str, id: &str) -> Result<Box<LocalSourceOverhead>> {
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route(connection)),
            connection,
            observation_id: id,
            analysis: LocalCaptureAnalysisKind::SourceOverhead,
            operation: guard.handle(),
        })
        .await?;
    let LocalCapturedAnalysis::SourceOverhead(result) = result else { panic!() };
    Ok(result)
}
#[tokio::test]
async fn successful_failed_and_unconfirmed_original_metadata_reuses_one_interpreter_without_payloads_or_identity_borrowing()
 {
    for case in [SourceAcquisitionCase::Complete, SourceAcquisitionCase::Failed, SourceAcquisitionCase::Unconfirmed] {
        let fixture = LocalCaptureFixture::source_acquisition(case).await;
        let delivery = fixture.outbox.as_ref().unwrap().delivery();
        let before = fixture.outbox.as_ref().unwrap().status(10, None).await.unwrap();
        let reader = OutboxCaptureReader::delivery(
            delivery,
            Default::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let analysis = analyze(&reader, "local-evidence", &fixture.manifest.capture.observation_id).await.unwrap();
        assert_eq!(analysis.connection(), "local-evidence");
        let original = analysis.original().unwrap();
        assert!(original.is_saveable());
        assert_eq!(original.seal, SourceAcquisitionSeal::Sealed);
        assert_eq!(original.summary.capture, fixture.manifest.capture);
        assert_eq!(original.summary.source_queries, Some(100));
        if case != SourceAcquisitionCase::Complete {
            assert!(original.summary.engine.is_none());
        }
        let report = analysis.measurements().unwrap();
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            serde_json::to_value(culprit_core::analysis::source_overhead::explain_recorded(original).unwrap()).unwrap()
        );
        assert_native_source_overhead_summary(
            &serde_json::to_value(original.summary.read_metrics.as_ref().unwrap()).unwrap(),
            fixture.manifest.read_metrics.as_ref().unwrap(),
        );
        assert_eq!(
            analysis.bytes_read(),
            std::fs::metadata(fixture.capture_directory.join("manifest.json")).unwrap().len()
        );
        let after = fixture.outbox.as_ref().unwrap().status(10, None).await.unwrap();
        assert_eq!((after.ready, after.source_debts), (before.ready, before.source_debts));
    }
}
#[tokio::test]
async fn read_only_directory_inspection_preserves_active_owner_foreign_route_refusal_and_exact_manifest_cap() {
    let fixture = LocalCaptureFixture::source_acquisition(SourceAcquisitionCase::Failed).await;
    let bytes = std::fs::metadata(fixture.capture_directory.join("manifest.json")).unwrap().len();
    let reader = OutboxCaptureReader::directory(
        fixture.directory.clone(),
        CompletedCaptureBudget { max_bytes: bytes, ..Default::default() },
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let id = &fixture.manifest.capture.observation_id;
    assert!(analyze(&reader, "foreign", id).await.is_err());
    assert_eq!(analyze(&reader, "local-evidence", id).await.unwrap().bytes_read(), bytes);
    assert_eq!(
        Outbox::open(crate::capture_fixture_roster(), &fixture.directory).err().unwrap().detail,
        Some(ErrorDetail::Outbox(OutboxProblem::Locked))
    );
    let tight = OutboxCaptureReader::directory(
        fixture.directory.clone(),
        CompletedCaptureBudget { max_bytes: bytes - 1, ..Default::default() },
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    assert!(analyze(&tight, "local-evidence", id).await.is_err());
    assert_eq!(tight.readers.available_permits(), 1);
}
#[tokio::test]
async fn allocation_without_manifest_is_typed_unavailable_not_a_borrowed_clock_or_zero_work() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut outbox = Outbox::create(crate::capture_fixture_roster(), &path, Default::default()).unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: Default::default(),
    };
    let lease = outbox
        .reserve_saved(
            "local-evidence",
            &request,
            culprit_native_collector::collector::analytical::test_support::fixture_capture_route("local-evidence"),
        )
        .await
        .unwrap();
    let id = lease.identity().observation_id.clone();
    let reader = OutboxCaptureReader::directory(
        path.clone(),
        Default::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    assert!(capture_scope_denied(&analyze(&reader, "local-evidence", &id).await.unwrap_err()));
    let local = OutboxLocalCaptureReader::directory(
        path,
        Default::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(local.timeout()).unwrap();
    let result = local
        .analyze(LocalCaptureByIdRequest {
            connection: "local-evidence",
            connection_id: "local-evidence",
            generation: None,
            observation_id: &id,
            analysis: LocalCaptureAnalysisKind::SourceOverhead,
            operation: guard.handle(),
        })
        .await
        .unwrap()
        .into_analysis();
    let LocalCapturedAnalysis::SourceOverhead(result) = result else { panic!("the requested metadata") };
    assert!(result.original().is_none());
    assert!(matches!(result.report(),HistoricalSourceOverhead::Unavailable{reason}
        if reason==&culprit_model::t!("view.source_overhead.initial_missing")));
    assert!(result.measurements().is_none());
    lease.finish().await.unwrap();
}
#[tokio::test]
async fn cancellation_at_projection_withdraws_publication_and_keeps_the_same_gate_until_worker_settlement() {
    let fixture = LocalCaptureFixture::source_acquisition(SourceAcquisitionCase::Failed).await;
    let mut reader = OutboxCaptureReader::directory(
        fixture.directory.clone(),
        Default::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let operation = guard.handle();
    let retained = std::sync::Mutex::new(Some(guard));
    reader.projection_boundary = Some(Arc::new(move || {
        drop(retained.lock().unwrap().take());
        Ok(())
    }));
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::SourceOverhead,
            operation,
        })
        .await;
    assert_eq!(result.unwrap_err().detail, Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));
    assert_eq!(reader.readers.available_permits(), 1);
    let status = fixture.outbox.as_ref().unwrap().status(10, None).await.unwrap();
    assert_eq!(status.ready, 0);
}

#[tokio::test]
async fn a_matching_manifest_digest_without_the_saved_binding_cannot_authorize_a_scan() {
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let home = tempfile::tempdir().unwrap();
    let ws = crate::Workspace::open_in(home.path(), roster.clone());
    ws.connections()
        .add(crate::NewConnection {
            name: "shop".into(),
            input: "mssql://reader@fixture.example.test/orders".into(),
            auth: Some(culprit_model::AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    let grant = ws.agent_read("shop").unwrap();
    let saved = grant.local_capture_route();
    let mut fixture = LocalCaptureFixture::source_acquisition_on(
        "shop",
        SourceAcquisitionCase::Complete,
        Some(CaptureRoute { id: saved.id, generation: saved.generation }),
    )
    .await;
    drop(fixture.outbox.take());
    let scan = ws.capture_local_scan("shop", crate::ScanAttachment::SOURCE_OVERHEAD).unwrap();
    let reader = OutboxLocalCaptureReader::directory(fixture.directory.clone(), Default::default(), roster).unwrap();
    let id = &fixture.manifest.capture.observation_id;
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let valid = reader.analyze(scan.request(id, guard.handle())).await.unwrap();
    assert_eq!(valid.saved_id(), saved.id);

    // Keep the journal digest consistent with the bytes. The missing saved association is the refusal.
    let path = fixture.capture_directory.join("manifest.json");
    let mut manifest: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(manifest.as_object_mut().unwrap().remove("local_saved_binding").is_some());
    let bytes = serde_json::to_vec(&manifest).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    let database = rusqlite::Connection::open(fixture.directory.join("journal.sqlite3")).unwrap();
    let rows = database
        .execute(
            "UPDATE captures SET manifest_sha = ?1 WHERE observation_id = ?2",
            rusqlite::params![culprit_model::plan::digest(&bytes), id],
        )
        .unwrap();
    assert_eq!(rows, 1);
    drop(database);
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    assert!(reader.analyze(scan.request(id, guard.handle())).await.is_err());
    assert!(ws.reports().history("shop").unwrap().reports.is_empty());
}

#[tokio::test]
async fn source_overhead_checked_invariant_refuses_complete_without_engine_mismatched_engine_unsealed_and_foreign_or_stale_route()
 {
    use crate::ProviderOperationObservation;
    use culprit_model::{AuthKind, snapshot_options::SnapshotOptions};
    use culprit_portable_roster::engine_ids;

    let full_roster = Arc::new(culprit_portable_roster::builtin_roster());

    // -------------------------------------------------------------------------
    // Case 1: Sealed Complete manifest tampered to strip `description` (engine == None)
    // must be refused everywhere (standalone inspect_source_overhead, OutboxCaptureReader,
    // and OutboxLocalCaptureReader).
    // -------------------------------------------------------------------------
    {
        let mut fixture = LocalCaptureFixture::source_acquisition(SourceAcquisitionCase::Complete).await;
        drop(fixture.outbox.take());
        let id = fixture.manifest.capture.observation_id.clone();
        let manifest_path = fixture.capture_directory.join("manifest.json");
        let mut value: serde_json::Value = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        value["description"] = serde_json::Value::Null;
        let tampered_bytes = serde_json::to_vec(&value).unwrap();
        std::fs::write(&manifest_path, &tampered_bytes).unwrap();
        let new_sha = culprit_model::plan::digest(&tampered_bytes);
        let journal_path = fixture.directory.join("journal.sqlite3");
        assert!(journal_path.exists(), "outbox journal must exist at {}", journal_path.display());
        let conn = rusqlite::Connection::open(&journal_path).unwrap();
        let updated = conn
            .execute("UPDATE captures SET manifest_sha = ?1 WHERE observation_id = ?2", rusqlite::params![new_sha, &id])
            .unwrap();
        assert_eq!(updated, 1);
        drop(conn);

        assert!(
            crate::inspect_source_overhead(&fixture.directory, &id).await.is_err(),
            "inspect_source_overhead must refuse Complete manifest with engine == None"
        );
        let dir_reader =
            OutboxCaptureReader::directory(fixture.directory.clone(), Default::default(), full_roster.clone()).unwrap();
        assert!(
            analyze(&dir_reader, "local-evidence", &id).await.is_err(),
            "OutboxCaptureReader::analyze must refuse Complete manifest with engine == None"
        );
        let guard = OperationGuard::new(dir_reader.timeout()).unwrap();
        assert!(
            dir_reader
                .analyze_authorized(AuthorizedLocalCaptureRequest {
                    authority: CaptureReadAuthority {
                        alias: "local-evidence".into(),
                        id: "local-evidence".into(),
                        generation:
                            culprit_native_collector::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION
                                .into(),
                        check: Arc::new(|| Ok(())),
                        roster: full_roster.clone(),
                        engine: engine_ids::MSSQL,
                    },
                    observation_id: &id,
                    analysis: LocalCaptureAnalysisKind::SourceOverhead,
                    operation: guard.handle(),
                })
                .await
                .is_err(),
            "OutboxCaptureReader::analyze_authorized must refuse Complete manifest with engine == None"
        );
        let local_reader =
            OutboxLocalCaptureReader::directory(fixture.directory.clone(), Default::default(), full_roster.clone())
                .unwrap();
        let guard = OperationGuard::new(local_reader.timeout()).unwrap();
        assert!(
            local_reader
                .analyze(LocalCaptureByIdRequest {
                    connection: "local-evidence",
                    connection_id: "local-evidence",
                    generation: None,
                    observation_id: &id,
                    analysis: LocalCaptureAnalysisKind::SourceOverhead,
                    operation: guard.handle(),
                })
                .await
                .is_err(),
            "OutboxLocalCaptureReader::analyze must refuse Complete manifest with engine == None"
        );
    }

    // -------------------------------------------------------------------------
    // Case 2: Complete capture with Some(MSSQL) engine refused on a POSTGRES route
    // Confirm both scan attachment and direct analysis on the same restricted route.
    // -------------------------------------------------------------------------
    {
        let home = tempfile::tempdir().unwrap();
        let ws = crate::Workspace::open_in(home.path(), full_roster.clone());
        ws.connections()
            .add(crate::NewConnection {
                name: "pg-route".into(),
                input: "postgres://reader@fixture.example.test/orders".into(),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        let scan_route = ws.capture_local_scan("pg-route", crate::ScanAttachment::SOURCE_OVERHEAD).unwrap();
        let stored_id = scan_route.saved_id().to_owned();
        let grant = ws.agent_read("pg-route").unwrap();
        let cap_route = grant.local_capture_route();
        let fixture = LocalCaptureFixture::source_acquisition_on(
            "pg-route",
            SourceAcquisitionCase::Complete,
            Some(CaptureRoute { id: &stored_id, generation: cap_route.generation }),
        )
        .await;
        let id = &fixture.manifest.capture.observation_id;
        let local_reader = OutboxLocalCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            Default::default(),
            full_roster.clone(),
        )
        .unwrap();
        let guard = OperationGuard::new(local_reader.timeout()).unwrap();
        let by_id = local_reader.analyze(scan_route.request(id, guard.handle())).await.unwrap();
        let err = scan_route
            .attach(&SnapshotOptions::default(), None, by_id, ProviderOperationObservation::unobserved())
            .await
            .and_then(|call| call.into_result())
            .unwrap_err();
        assert_eq!(err.detail, Some(ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));

        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            Default::default(),
            full_roster.clone(),
        )
        .unwrap();
        let guard = OperationGuard::new(reader.timeout()).unwrap();
        let connections = ws.connections();
        let selected = connections.select("pg-route").unwrap();
        let err = ws
            .analyze_local_capture(
                &selected,
                &reader,
                LocalCaptureRequest {
                    route: Some(LocalCaptureRoute { id: &stored_id, generation: cap_route.generation }),
                    connection: "pg-route",
                    observation_id: id,
                    analysis: LocalCaptureAnalysisKind::SourceOverhead,
                    operation: guard.handle(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.detail, Some(ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));
    }

    // -------------------------------------------------------------------------
    // Case 3: Failed (engine == None, sealed) capture:
    //   (a) foreign connection refused on attach & read;
    //   (b) stale/older generation refused on LocalCaptureScan::attach & OutboxCaptureReader;
    // -------------------------------------------------------------------------
    {
        let home = tempfile::tempdir().unwrap();
        let ws = crate::Workspace::open_in(home.path(), full_roster.clone());
        for name in ["conn-a", "conn-b"] {
            ws.connections()
                .add(crate::NewConnection {
                    name: name.into(),
                    input: "mssql://reader@fixture.example.test/orders".into(),
                    auth: Some(AuthKind::PASSWORD),
                    ..Default::default()
                })
                .unwrap();
        }
        // Build Failed capture bound to conn-a's initial generation (gen_v1).
        let conn_a_v1 = ws.agent_read("conn-a").unwrap();
        let route_a_v1 = conn_a_v1.local_capture_route();
        let id_a = route_a_v1.id.to_owned();
        let gen_a_v1 = route_a_v1.generation.to_owned();
        let failed_a = LocalCaptureFixture::source_acquisition_on(
            "conn-a",
            SourceAcquisitionCase::Failed,
            Some(CaptureRoute { id: &id_a, generation: &gen_a_v1 }),
        )
        .await;
        let obs_a = failed_a.manifest.capture.observation_id.clone();

        // (a) Foreign connection conn-b cannot read or attach conn-a's failed capture.
        let reader_a = OutboxCaptureReader::delivery(
            failed_a.outbox.as_ref().unwrap().delivery(),
            Default::default(),
            full_roster.clone(),
        )
        .unwrap();
        let conn_b = ws.agent_read("conn-b").unwrap();
        let guard = OperationGuard::new(reader_a.timeout()).unwrap();
        assert!(
            reader_a
                .analyze_authorized(conn_b.local_capture_request(
                    &obs_a,
                    LocalCaptureAnalysisKind::SourceOverhead,
                    guard.handle(),
                ))
                .await
                .is_err(),
            "foreign connection must not read conn-a's failed capture"
        );

        let local_a = OutboxLocalCaptureReader::delivery(
            failed_a.outbox.as_ref().unwrap().delivery(),
            Default::default(),
            full_roster.clone(),
        )
        .unwrap();
        let guard = OperationGuard::new(local_a.timeout()).unwrap();
        let by_id_a = local_a
            .analyze(LocalCaptureByIdRequest {
                connection: "conn-a",
                connection_id: &id_a,
                generation: Some(&gen_a_v1),
                observation_id: &obs_a,
                analysis: LocalCaptureAnalysisKind::SourceOverhead,
                operation: guard.handle(),
            })
            .await
            .unwrap();
        let scan_b = ws.capture_local_scan("conn-b", crate::ScanAttachment::SOURCE_OVERHEAD).unwrap();
        let err = scan_b
            .attach(&SnapshotOptions::default(), None, by_id_a, ProviderOperationObservation::unobserved())
            .await
            .and_then(|call| call.into_result())
            .unwrap_err();
        assert_eq!(err.detail, Some(ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));

        // (b) Bump conn-a's generation (gen_v2 != gen_v1): reading with gen_v2 AND attaching the gen_v1
        // failed capture (engine == None) via LocalCaptureScan::attach must BOTH be refused.
        ws.set_agent_access("conn-a", crate::AgentAccess::Query).unwrap();
        let conn_a_v2 = ws.agent_read("conn-a").unwrap();
        assert_ne!(conn_a_v2.local_capture_route().generation, gen_a_v1);
        let guard = OperationGuard::new(reader_a.timeout()).unwrap();
        assert!(
            reader_a
                .analyze_authorized(conn_a_v2.local_capture_request(
                    &obs_a,
                    LocalCaptureAnalysisKind::SourceOverhead,
                    guard.handle(),
                ))
                .await
                .is_err(),
            "stale generation must be refused by OutboxCaptureReader"
        );
        let guard = OperationGuard::new(local_a.timeout()).unwrap();
        let by_id_stale = local_a
            .analyze(LocalCaptureByIdRequest {
                connection: "conn-a",
                connection_id: &id_a,
                generation: Some(&gen_a_v1),
                observation_id: &obs_a,
                analysis: LocalCaptureAnalysisKind::SourceOverhead,
                operation: guard.handle(),
            })
            .await
            .unwrap();
        let scan_a_v2 = ws.capture_local_scan("conn-a", crate::ScanAttachment::SOURCE_OVERHEAD).unwrap();
        let err = scan_a_v2
            .attach(&SnapshotOptions::default(), None, by_id_stale, ProviderOperationObservation::unobserved())
            .await
            .and_then(|call| call.into_result())
            .unwrap_err();
        assert_eq!(
            err.detail,
            Some(ErrorDetail::Delivery(DeliveryProblem::InvalidContract)),
            "LocalCaptureScan::attach must refuse failed (engine == None) capture from an older generation"
        );
    }

    // -------------------------------------------------------------------------
    // Case 4: Unsealed (Provisional) and missing-manifest (Unavailable) SourceOverhead
    // captures are refused by a scoped read. A by-id historical read cannot bypass the refusal.
    // -------------------------------------------------------------------------
    {
        let root = tempfile::tempdir().unwrap();
        let outbox_dir = root.path().join("outbox");
        let mut outbox = Outbox::create(crate::capture_fixture_roster(), &outbox_dir, Default::default()).unwrap();
        let home = tempfile::tempdir().unwrap();
        let ws = crate::Workspace::open_in(home.path(), full_roster.clone());
        ws.connections()
            .add(crate::NewConnection {
                name: "provisional-conn".into(),
                input: "mssql://reader@fixture.example.test/orders".into(),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        let grant = ws.agent_read("provisional-conn").unwrap();
        let cap_route = grant.local_capture_route();
        let req = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_activity(),
            budget: CollectionBudget::default(),
        };
        let delivery = outbox.delivery();
        let mut lease = outbox
            .reserve_saved(
                "provisional-conn",
                &req,
                CaptureRoute { id: cap_route.id, generation: cap_route.generation },
            )
            .await
            .unwrap();
        let obs_id = lease.identity().observation_id.clone();

        // Missing-manifest allocation is inspectable by id, but cannot supply a scan.
        let local_reader =
            OutboxLocalCaptureReader::delivery(delivery, Default::default(), full_roster.clone()).unwrap();
        let guard = OperationGuard::new(local_reader.timeout()).unwrap();
        let unavailable_by_id = local_reader
            .analyze(LocalCaptureByIdRequest {
                connection: "provisional-conn",
                connection_id: cap_route.id,
                generation: None,
                observation_id: &obs_id,
                analysis: LocalCaptureAnalysisKind::SourceOverhead,
                operation: guard.handle(),
            })
            .await
            .unwrap();
        let scan_unavail = ws.capture_local_scan("provisional-conn", crate::ScanAttachment::SOURCE_OVERHEAD).unwrap();
        let err = scan_unavail
            .attach(&SnapshotOptions::default(), None, unavailable_by_id, ProviderOperationObservation::unobserved())
            .await
            .and_then(|call| call.into_result())
            .unwrap_err();
        assert_eq!(err.detail, Some(ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));

        let guard = OperationGuard::new(local_reader.timeout()).unwrap();
        let scoped = ws.capture_local_scan("provisional-conn", crate::ScanAttachment::SOURCE_OVERHEAD).unwrap();
        assert!(
            local_reader.analyze(scoped.request(&obs_id, guard.handle())).await.is_err(),
            "a missing manifest must refuse a generation-bound read"
        );

        // Now write a real unsealed (Provisional) manifest via PendingOpen while the lease is still open.
        struct PendingOpen {
            entered: tokio::sync::Notify,
        }
        #[async_trait::async_trait]
        impl culprit_native_collector::collector::capture::SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles>
            for PendingOpen
        {
            fn capture_admission(
                &self,
            ) -> Arc<
                dyn culprit_native_collector::collector::capture::CaptureAdmission<
                        culprit_core::telemetry::BuiltinCaptureFiles,
                    >,
            > {
                crate::capture_fixture_roster()
            }
            async fn open(&self, _: &CollectionRequest) -> Result<Box<TelemetrySource>> {
                self.entered.notify_one();
                std::future::pending().await
            }
        }
        let lease_dir = lease.directory().to_owned();
        let lease_identity = lease.identity().clone();
        let cancellation = tokio_util::sync::CancellationToken::new();
        let pending = PendingOpen { entered: tokio::sync::Notify::new() };
        let gate = culprit_admission::SourceGate::default();
        {
            let acquiring = culprit_native_collector::collector::capture::collect(
                &gate,
                &pending,
                req,
                &lease_dir,
                lease_identity,
                &cancellation,
                Some(&mut lease),
            );
            tokio::pin!(acquiring);
            tokio::select! {
                result = &mut acquiring => panic!("controlled acquisition must still be pending: {result:?}"),
                _ = pending.entered.notified() => (),
            }
            let guard = OperationGuard::new(local_reader.timeout()).unwrap();
            let provisional_by_id = local_reader
                .analyze(LocalCaptureByIdRequest {
                    connection: "provisional-conn",
                    connection_id: cap_route.id,
                    generation: None,
                    observation_id: &obs_id,
                    analysis: LocalCaptureAnalysisKind::SourceOverhead,
                    operation: guard.handle(),
                })
                .await
                .unwrap();
            let scan_prov = ws.capture_local_scan("provisional-conn", crate::ScanAttachment::SOURCE_OVERHEAD).unwrap();
            let err = scan_prov
                .attach(
                    &SnapshotOptions::default(),
                    None,
                    provisional_by_id,
                    ProviderOperationObservation::unobserved(),
                )
                .await
                .and_then(|call| call.into_result())
                .unwrap_err();
            assert_eq!(
                err.detail,
                Some(ErrorDetail::Delivery(DeliveryProblem::InvalidContract)),
                "LocalCaptureScan::attach must refuse unsealed (Provisional) SourceOverhead"
            );

            let guard = OperationGuard::new(local_reader.timeout()).unwrap();
            let LocalCapturedAnalysis::SourceOverhead(provisional_so) = local_reader
                .analyze(LocalCaptureByIdRequest {
                    connection: "provisional-conn",
                    connection_id: cap_route.id,
                    generation: None,
                    observation_id: &obs_id,
                    analysis: LocalCaptureAnalysisKind::SourceOverhead,
                    operation: guard.handle(),
                })
                .await
                .unwrap()
                .into_analysis()
            else {
                panic!("expected SourceOverhead")
            };
            assert_eq!(provisional_so.original().unwrap().seal, SourceAcquisitionSeal::Provisional);
            let guard = OperationGuard::new(local_reader.timeout()).unwrap();
            assert!(
                local_reader.analyze(scoped.request(&obs_id, guard.handle())).await.is_err(),
                "a provisional manifest must refuse a generation-bound read"
            );

            cancellation.cancel();
            let _ = acquiring.await;
        }
        lease.finish().await.unwrap();
    }
}
