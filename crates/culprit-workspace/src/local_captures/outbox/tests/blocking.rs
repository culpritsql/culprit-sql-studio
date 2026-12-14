use super::*;
use crate::capture_fixtures::blocking::BlockingCase;
use crate::capture_fixtures::blocking::blocking_evidence;
use crate::capture_fixtures::blocking::blocking_evidence_cases;
use culprit_model::coverage::SourceState;
use culprit_model::{
    error::{ErrorDetail, Result},
    error_detail::DeliveryProblem,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    limits::OperationGuard,
};
#[cfg(test)]
use culprit_portable_roster::engine_ids;
use culprit_protocol::{NativeRecordIdentity, SourcePartition, SourceShutdown};

async fn analyze(reader: &OutboxCaptureReader, id: &str) -> Result<LocalBlockingAnalysis> {
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: id,
            analysis: LocalCaptureAnalysisKind::Blocking,
            operation: guard.handle(),
        })
        .await?;
    assert_eq!(result.kind(), LocalCaptureAnalysisKind::Blocking);
    let LocalCapturedAnalysis::Blocking(result) = result else { panic!("authenticated original and closure") };
    Ok(*result)
}

#[tokio::test]
async fn an_authenticated_pair_reuses_the_same_pure_graph_and_preserves_all_native_binding_states() {
    for (source, rows) in blocking_evidence_cases() {
        let fixture = LocalCaptureFixture::activity(source, rows).await;
        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let analysis = analyze(&reader, &fixture.manifest.capture.observation_id).await.unwrap();
        let frame = analysis.followup().frame().unwrap();
        let rows = frame.rows().collect::<Vec<_>>();
        let expected = culprit_core::analysis::focused_blocking::explain_in_roster(
            frame.source(),
            &rows,
            true,
            &culprit_portable_roster::builtin_roster(),
        )
        .unwrap();
        assert_eq!(serde_json::to_value(analysis.report()).unwrap(), serde_json::to_value(expected).unwrap());
        let report = analysis.report();
        let original = analysis.original().frame().unwrap();
        assert_eq!(report.original.capture_ref(), *analysis.original().capture());
        let NativeRecordIdentity::Activity(key) = &report.original.native_key else { panic!("original participant") };
        assert!(original.row(key).is_some());
        assert_eq!(analysis.original().connection(), analysis.followup().connection());
        assert_eq!(analysis.followup().capture().capture, fixture.manifest.capture);
        assert_eq!(&report.context, frame.context());
        assert!(report.read_complete);
        assert_eq!(report.observed_rows, frame.native().observations);
        assert_eq!(report.source_state, frame.native().coverage.state);
        assert_eq!(analysis.bytes_read(), analysis.original().bytes_read() + analysis.followup().bytes_read());
        assert_eq!(analysis.followup().bytes_read(), fixture.original_bytes());
        assert_ne!(original.native().at, frame.native().at);
        if report.binding == FocusedRequestBinding::UnverifiedOriginalScope {
            assert_eq!(original.source().partition, SourcePartition::Target);
            assert!(frame.context().has_qualified_local_owner(), "a current local owner does not repair the original");
        }
        if report.source_state == SourceState::Unavailable {
            assert!(report.relationships.is_empty() && report.blocking.is_none());
            assert_eq!(report.membership, FocusedRequestMembership::Unavailable);
        }
    }
}

#[tokio::test]
async fn unavailable_owner_context_and_native_request_end_remain_explicit_after_full_local_verification() {
    for case in [
        BlockingCase::IdleOwner,
        BlockingCase::HiddenOwner,
        BlockingCase::PreparedOwner,
        BlockingCase::LookupLimited,
        BlockingCase::RequestChanged,
        BlockingCase::RequestMissing,
    ] {
        let (source, rows) = blocking_evidence(case);
        let fixture = LocalCaptureFixture::activity(source, rows).await;
        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let analysis = analyze(&reader, &fixture.manifest.capture.observation_id).await.unwrap();
        let report = analysis.report();
        match case {
            BlockingCase::IdleOwner => {
                let chain = &report.blocking.as_ref().unwrap().chains[0];
                assert_eq!(chain.head_kind, culprit_protocol::blocking::HeadKind::IdleInTransaction);
                assert!(
                    chain.tree.context.as_ref().unwrap().sql.is_none(),
                    "previous SQL cannot identify the idle transaction owner"
                );
            }
            BlockingCase::HiddenOwner | BlockingCase::PreparedOwner | BlockingCase::LookupLimited => {
                assert!(report.relationships.iter().any(|edge| !edge.owner_observed));
                assert!(report.blocking.as_ref().unwrap().chains[0].tree.context.is_none());
            }
            BlockingCase::RequestChanged => {
                assert_eq!(report.request_end, BlockingRequestState::Changed)
            }
            BlockingCase::RequestMissing => {
                assert_eq!(report.request_end, BlockingRequestState::Missing)
            }
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn cold_reads_retain_the_exact_original_capture_and_refuse_an_ordinary_activity_answer() {
    let (source, rows) = blocking_evidence(BlockingCase::Matched);
    let mut fixture = LocalCaptureFixture::activity(source, rows).await;
    let delivery = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let before = analyze(&delivery, &fixture.manifest.capture.observation_id).await.unwrap();
    let parent = before.original().capture().clone();
    let report = serde_json::to_value(before.report()).unwrap();
    drop(delivery);
    drop(fixture.outbox.take());
    let reader = OutboxCaptureReader::directory(
        fixture.directory.clone(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let after = analyze(&reader, &fixture.manifest.capture.observation_id).await.unwrap();
    assert_eq!(after.original().capture(), &parent);
    assert_eq!(serde_json::to_value(after.report()).unwrap(), report);
    assert_eq!(
        analyze(&reader, &parent.capture.observation_id).await.unwrap_err().detail,
        Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)),
        "a baseline alone is never a focused blocking closure"
    );
}

#[tokio::test]
async fn selected_ticket_context_reopens_the_exact_original_and_keeps_candidates_across_cold_local_reads() {
    for case in [
        crate::capture_fixtures::mysql_metadata_context::MetadataLockContextCase::Mysql,
        crate::capture_fixtures::mysql_metadata_context::MetadataLockContextCase::Mariadb,
    ] {
        let (source, rows) = crate::capture_fixtures::mysql_metadata_context::metadata_lock_context_evidence(case);
        let mut fixture = LocalCaptureFixture::activity(source, rows).await;
        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let first = analyze(&reader, &fixture.manifest.capture.observation_id).await.unwrap();
        assert_eq!(first.original().capture(), &first.report().original.capture_ref());
        assert_eq!(first.report().metadata_queue.evidence.candidates.len(), 1);
        assert!(first.report().metadata_queue.evidence.cascades.is_empty());
        assert!(first.report().relationships.is_empty());
        let original = first.original().capture().clone();
        let report = serde_json::to_value(first.report()).unwrap();
        drop(reader);
        drop(fixture.outbox.take());
        let reader = OutboxCaptureReader::directory(
            fixture.directory.clone(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let cold = analyze(&reader, &fixture.manifest.capture.observation_id).await.unwrap();
        assert_eq!(cold.original().capture(), &original);
        assert_eq!(serde_json::to_value(cold.report()).unwrap(), report);
    }
}

#[tokio::test]
async fn scoped_blocking_checks_the_frame_owner_against_the_saved_engine() {
    let (source, rows) = blocking_evidence(BlockingCase::Matched);
    let owner = source.target.engine();
    assert_ne!(owner, engine_ids::SQLITE);
    let fixture = LocalCaptureFixture::activity(source, rows).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    for (engine, accepted) in [(owner, true), (engine_ids::SQLITE, false)] {
        let guard = OperationGuard::new(reader.timeout()).unwrap();
        let route = fixture_route("local-evidence");
        let result = reader
            .analyze_authorized(AuthorizedLocalCaptureRequest {
                authority: CaptureReadAuthority {
                    alias: "local-evidence".into(),
                    id: route.id.into(),
                    generation: route.generation.into(),
                    check: Arc::new(|| Ok(())),
                    roster: roster.clone(),
                    engine,
                },
                observation_id: &fixture.manifest.capture.observation_id,
                analysis: LocalCaptureAnalysisKind::Blocking,
                operation: guard.handle(),
            })
            .await;
        if accepted {
            assert!(matches!(result, Ok(LocalCapturedAnalysis::Blocking(_))));
        } else {
            assert_eq!(result.unwrap_err().message, culprit_model::t!("collection.invalid_source"));
        }
    }
}

#[tokio::test]
async fn scoped_blocking_checks_structure_and_authority_before_engine_policy() {
    let (source, rows) = blocking_evidence(BlockingCase::Matched);
    let engine = source.target.engine();
    let fixture = LocalCaptureFixture::activity(source, rows).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        Default::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let route = fixture_route("local-evidence");
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap(),
    ] {
        let roster = Arc::new(roster);
        let guard = OperationGuard::new(reader.timeout()).unwrap();
        let checked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let request = |observation_id| {
            let checked = checked.clone();
            AuthorizedLocalCaptureRequest {
                authority: CaptureReadAuthority {
                    alias: "local-evidence".into(),
                    id: route.id.into(),
                    generation: route.generation.into(),
                    check: Arc::new(move || {
                        checked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Err(denied_capture_scope("local-evidence"))
                    }),
                    roster: roster.clone(),
                    engine: engine.clone(),
                },
                observation_id,
                analysis: LocalCaptureAnalysisKind::Blocking,
                operation: guard.handle(),
            }
        };
        let malformed = reader.analyze_authorized(request("../invalid")).await.unwrap_err();
        assert_eq!(malformed.detail, Some(ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));
        assert_eq!(checked.load(std::sync::atomic::Ordering::SeqCst), 0);
        let denied = reader.analyze_authorized(request(&fixture.manifest.capture.observation_id)).await.unwrap_err();
        assert!(capture_scope_denied(&denied));
        assert_eq!(checked.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn excluded_blocking_owner_is_rejected_before_a_corrupt_body_is_read() {
    let (source, rows) = blocking_evidence(BlockingCase::Matched);
    let engine = source.target.engine();
    let home = tempfile::tempdir().unwrap();
    let full = crate::Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let name = "blocked";
    full.connections()
        .add(crate::NewConnection {
            name: name.into(),
            input: "postgres://reader@fixture.example.test/orders".into(),
            engine: Some(engine.clone()),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let admitted = full.agent_read(name).unwrap();
    let route = admitted.local_capture_route();
    let fixture = LocalCaptureFixture::with_shutdown_on(
        source,
        rows,
        SourceShutdown::Quiescent,
        CaptureRoute { id: route.id, generation: route.generation },
    )
    .await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        Default::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let id = &fixture.manifest.capture.observation_id;
    let kind = LocalCaptureAnalysisKind::Blocking;
    assert!(reader.analyze_authorized(admitted.local_capture_request(id, kind, guard.handle())).await.is_ok());
    std::fs::write(fixture.capture_directory.join(&fixture.manifest.files[0].file), b"bad body").unwrap();

    let narrow = crate::Workspace::open_in(
        home.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
    );
    let excluded = narrow.agent_read(name).unwrap();
    let error = reader.analyze_authorized(excluded.local_capture_request(id, kind, guard.handle())).await.unwrap_err();
    assert_eq!(error.code, narrow.roster().require(&engine).unwrap_err().code);
    assert_eq!(error.message, narrow.roster().require(&engine).unwrap_err().message);
    assert_eq!(error.hint, narrow.roster().require(&engine).unwrap_err().hint);
}
