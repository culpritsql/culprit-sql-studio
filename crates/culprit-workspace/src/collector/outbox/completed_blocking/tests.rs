use super::super::completed_capture::{CompletedCaptureLookup, ReadControl};
use super::*;
use crate::capture_fixtures::blocking::BlockingCase;
use crate::capture_fixtures::blocking::blocking_evidence;
use crate::capture_fixtures::blocking::blocking_evidence_cases;
use crate::collector::analytical::test_support::LocalCaptureFixture;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem, OutboxProblem};
use culprit_model::{ErrorDetail, limits::OperationGuard};
use culprit_protocol::{DiagnosticCaptureRef, NativeRecordIdentity, SourceShutdown};
use std::path::PathBuf;

async fn read(fixture: &LocalCaptureFixture, budget: CompletedCaptureBudget) -> Result<CompletedBlocking> {
    let guard = OperationGuard::new(budget.timeout).unwrap();
    fixture
        .outbox
        .as_ref()
        .unwrap()
        .delivery()
        .with_completed_blocking(
            CompletedCaptureLookup {
                connection_id: "local-evidence",
                observation_id: &fixture.manifest.capture.observation_id,
            },
            budget,
            guard.handle(),
            (),
            Ok,
        )
        .await
}

fn parent(fixture: &LocalCaptureFixture) -> DiagnosticCaptureRef {
    let (_, result) = fixture.manifest.description.as_ref().unwrap().observation.focused_blocking_result().unwrap();
    result.focus.parent.capture_ref()
}
fn parent_directory(fixture: &LocalCaptureFixture) -> PathBuf {
    fixture.capture_directory.parent().unwrap().join(parent(fixture).capture.observation_id)
}
fn parent_manifest(fixture: &LocalCaptureFixture) -> CollectionManifest {
    serde_json::from_slice(&std::fs::read(parent_directory(fixture).join("manifest.json")).unwrap()).unwrap()
}
fn original_bytes(fixture: &LocalCaptureFixture) -> u64 {
    let directory = parent_directory(fixture);
    let manifest = parent_manifest(fixture);
    std::fs::metadata(directory.join("manifest.json")).unwrap().len()
        + manifest.files.iter().map(|file| u64::from(file.bytes)).sum::<u64>()
}

#[tokio::test]
async fn a_focused_capture_loads_its_exact_original_once_without_replacing_either_native_scope_or_clock() {
    for (source, rows) in blocking_evidence_cases() {
        let fixture = LocalCaptureFixture::activity(source, rows).await;
        let pair = read(&fixture, CompletedCaptureBudget::default()).await.unwrap();
        assert_eq!(pair.original().capture(), &parent(&fixture));
        assert_eq!(&pair.followup().capture().capture, &fixture.manifest.capture);
        assert_eq!(pair.original().connection(), "local-evidence");
        assert_eq!(pair.followup().connection(), pair.original().connection());
        assert_eq!(pair.original().source(), parent_manifest(&fixture).description.as_ref().unwrap());
        assert_eq!(pair.followup().source(), fixture.manifest.description.as_ref().unwrap());
        assert_eq!(pair.original().records().len(), 1);
        for input in [pair.original(), pair.followup()] {
            let frame = input.frame().unwrap();
            assert!(frame.read_complete());
            assert_eq!(frame.rows().count(), frame.native().observations as usize);
            for reference in input.references() {
                assert_eq!(&reference.capture_ref(), input.capture());
            }
        }
        assert_ne!(pair.original().frame().unwrap().native().at, pair.followup().frame().unwrap().native().at);
        assert_eq!(pair.original().bytes_read(), original_bytes(&fixture));
        assert_eq!(pair.followup().bytes_read(), fixture.original_bytes());
        assert_eq!(pair.bytes_read(), original_bytes(&fixture) + fixture.original_bytes());
        assert_eq!(pair.followup().collected_from(), fixture.manifest.started_at);
        assert_eq!(Some(pair.followup().collected_until()), fixture.manifest.finished_at.as_deref());
    }
}

#[tokio::test]
async fn both_originals_share_one_row_byte_and_absolute_deadline_allowance() {
    let (source, rows) = blocking_evidence(BlockingCase::Matched);
    let fixture = LocalCaptureFixture::activity(source, rows).await;
    let bytes = original_bytes(&fixture) + fixture.original_bytes();
    let rows = fixture.manifest.description.as_ref().unwrap().observation.activity().unwrap().observations + 1;
    assert!(rows > 2);
    for budget in [
        CompletedCaptureBudget { max_rows: rows - 1, ..Default::default() },
        CompletedCaptureBudget { max_bytes: bytes - 1, ..Default::default() },
    ] {
        assert_eq!(
            read(&fixture, budget).await.unwrap_err().detail,
            Some(ErrorDetail::Delivery(DeliveryProblem::Capacity))
        );
    }
    let pair = read(&fixture, CompletedCaptureBudget { max_rows: rows, max_bytes: bytes, ..Default::default() })
        .await
        .unwrap();
    assert_eq!(pair.bytes_read(), bytes);

    let budget = CompletedCaptureBudget::default();
    let guard = OperationGuard::new(budget.timeout).unwrap();
    let mut read = CompletedCaptureRead::activity_lookup(
        CompletedCaptureLookup {
            connection_id: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
        }
        .into(),
        budget,
        guard.handle(),
    )
    .unwrap();
    let ReadControl::Operation { deadline: before, .. } = &read.control else { panic!() };
    let before = *before;
    read.select_activity_reference(parent(&fixture)).unwrap();
    let ReadControl::Operation { deadline: after, .. } = &read.control else { panic!() };
    assert_eq!(before, *after, "selecting a prerequisite never restarts the owning deadline");
    drop(guard);
    assert_eq!(
        read.select_activity_reference(parent(&fixture)).unwrap_err().detail,
        Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled))
    );
}

#[tokio::test]
async fn a_cold_missing_or_changed_original_cannot_be_substituted_by_a_valid_followup() {
    for remove in [true, false] {
        let (source, rows) = blocking_evidence(BlockingCase::Matched);
        let mut fixture = LocalCaptureFixture::activity(source, rows).await;
        let original = parent_directory(&fixture);
        if remove {
            std::fs::remove_file(original.join("manifest.json")).unwrap();
        } else {
            let manifest = parent_manifest(&fixture);
            let body = original.join(&manifest.files[0].file);
            let text = std::fs::read_to_string(&body).unwrap();
            let forged = text.replace("native-pg-statement-42", "native-pg-statement-99");
            assert_ne!(text, forged);
            assert_eq!(text.len(), forged.len());
            std::fs::write(body, forged).unwrap();
        }
        drop(fixture.outbox.take());
        fixture.outbox = Some(
            super::super::Outbox::open(crate::collector::capture::test_capture_admission(), &fixture.directory)
                .unwrap(),
        );
        let error = read(&fixture, CompletedCaptureBudget::default()).await.unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::Integrity)));
    }
}

#[tokio::test]
async fn exact_capture_binding_refuses_other_authenticated_generations_and_connections() {
    let (source, rows) = blocking_evidence(BlockingCase::Matched);
    let fixture = LocalCaptureFixture::activity(source, rows).await;
    let original = read(&fixture, CompletedCaptureBudget::default()).await.unwrap();
    let (mut source, rows) = blocking_evidence(BlockingCase::Matched);
    let SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } =
        &mut source.observation
    else {
        panic!()
    };
    result.focus.original.key.session.generation = "2020-01-01T10:59:42.000000Z".into();
    // This is a separately captured original with a valid new generation, not a rewritten sealed body.
    result.focus.parent.native_key = NativeRecordIdentity::Activity(result.focus.original.key.clone());
    // The follow-up must also carry that same original key to remain an internally coherent closure.
    let mut rows = rows;
    for row in &mut rows {
        if let TelemetryRecord::Activity(row) = row
            && row.key.session.id == "42"
        {
            row.key = result.focus.original.key.clone();
        }
    }
    let second = LocalCaptureFixture::activity(source, rows).await;
    let second = read(&second, CompletedCaptureBudget::default()).await.unwrap();
    let (foreign, _) = second.into_inputs();
    let (_, followup) = original.into_inputs();
    assert_eq!(
        CompletedBlocking::new(foreign, followup, 0).unwrap_err().detail,
        Some(ErrorDetail::Delivery(DeliveryProblem::Integrity))
    );

    let guard = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
    let error = fixture
        .outbox
        .as_ref()
        .unwrap()
        .delivery()
        .with_completed_blocking(
            CompletedCaptureLookup {
                connection_id: "different-connection",
                observation_id: &fixture.manifest.capture.observation_id,
            },
            CompletedCaptureBudget::default(),
            guard.handle(),
            (),
            Ok,
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)));
}

#[tokio::test]
async fn an_unsettled_followup_never_projects_a_successful_empty_closure() {
    let (source, rows) = blocking_evidence(BlockingCase::Matched);
    let fixture = LocalCaptureFixture::with_shutdown(source, rows, SourceShutdown::Unconfirmed).await;
    let error = read(&fixture, CompletedCaptureBudget::default()).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::SourceUnconfirmed)));
}

#[tokio::test]
async fn a_focused_read_requires_its_parents_saved_generation_before_opening_either_body() {
    use crate::collector::{
        analytical::test_support::fixture_capture_route,
        outbox::{CaptureRoute, ScopedCaptureLookup},
    };
    let current = fixture_capture_route("local-evidence");
    let older = CaptureRoute { generation: "185da8315d3f53df590a4175edb59a52-0000000000000002", ..current };
    for allowed in [true, false] {
        let (source, rows) = blocking_evidence(BlockingCase::Matched);
        let fixture = LocalCaptureFixture::activity_with_bound_parent(
            source,
            rows,
            current,
            if allowed { current } else { older },
        )
        .await;
        let id = &fixture.manifest.capture.observation_id;
        if !allowed {
            for path in [
                fixture.capture_directory.join(&fixture.manifest.files[0].file),
                parent_directory(&fixture).join(&parent_manifest(&fixture).files[0].file),
            ] {
                std::fs::write(path, b"damaged body").unwrap();
            }
        }
        let budget = CompletedCaptureBudget::default();
        let operation = OperationGuard::new(budget.timeout).unwrap();
        let result = fixture
            .outbox
            .as_ref()
            .unwrap()
            .delivery()
            .with_completed_blocking(
                ScopedCaptureLookup { route: current, observation_id: id },
                budget,
                operation.handle(),
                (),
                Ok,
            )
            .await;
        if allowed {
            assert_eq!(result.unwrap().original().capture(), &parent(&fixture));
        } else {
            assert_eq!(result.unwrap_err().detail, Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)));
        }
    }
}

#[tokio::test]
async fn a_bound_followup_checks_the_parents_current_association_before_any_body_opens() {
    use crate::collector::{analytical::test_support::fixture_capture_route, outbox::ScopedCaptureLookup};
    let route = fixture_capture_route("local-evidence");
    let (source, rows) = blocking_evidence(BlockingCase::Matched);
    let fixture = LocalCaptureFixture::activity_with_bound_parent(source, rows, route, route).await;
    let original = parent(&fixture);
    let outbox = fixture.outbox.as_ref().unwrap();
    let budget = CompletedCaptureBudget::default();
    let read = || async {
        let operation = OperationGuard::new(budget.timeout).unwrap();
        outbox
            .delivery()
            .with_completed_blocking(
                ScopedCaptureLookup { route, observation_id: &fixture.manifest.capture.observation_id },
                budget,
                operation.handle(),
                (),
                Ok,
            )
            .await
    };
    assert_eq!(read().await.unwrap().original().capture(), &original);

    outbox
        .files
        .run(|| {
            let id = original.capture.observation_id.clone();
            move |files| {
                files
                    .journal
                    .test_conn()
                    .execute("UPDATE captures SET saved_id='fixture-other' WHERE observation_id=?1", [&id])
                    .unwrap();
                Ok(())
            }
        })
        .await
        .unwrap();
    for damaged in [false, true] {
        if damaged {
            std::fs::write(fixture.capture_directory.join(&fixture.manifest.files[0].file), b"damaged body").unwrap();
        }
        outbox
            .files
            .run(|| {
                let id = fixture.manifest.capture.observation_id.clone();
                move |files| {
                    let operation = OperationGuard::new(budget.timeout)?;
                    let mut read = CompletedCaptureRead::activity_lookup(
                        ScopedCaptureLookup { route, observation_id: &id }.into(),
                        budget,
                        operation.handle(),
                    )?;
                    let before = crate::collector::outbox::artifacts::ARTIFACT_OPENS.get();
                    let error = files.scoped_blocking(&mut read, None).unwrap_err();
                    assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)));
                    assert_eq!(crate::collector::outbox::artifacts::ARTIFACT_OPENS.get(), before);
                    Ok(())
                }
            })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn focused_capture_refuses_another_saved_owners_parent_before_reading_its_bad_body() {
    use crate::collector::analytical::test_support::fixture_capture_route;
    let own = fixture_capture_route("local-evidence");
    let foreign = fixture_capture_route("other-source");
    let (source, rows) = blocking_evidence(BlockingCase::Matched);
    let mut fixture = LocalCaptureFixture::activity_with_bound_parent(source, rows, own, own).await;
    let (_, result) = fixture.manifest.description.as_ref().unwrap().observation.focused_blocking_result().unwrap();
    let reference = result.focus.parent.clone();
    let directory = parent_directory(&fixture);
    let name = parent_manifest(&fixture).files[0].file.clone();
    let outbox = fixture.outbox.as_mut().unwrap();

    let result = outbox.diagnostic_evidence_for_saved(&reference, own.id).await.unwrap();
    assert!(matches!(result.1.record, TelemetryRecord::Activity(_)));
    std::fs::write(directory.join(name), b"invalid body").unwrap();
    let error = outbox.diagnostic_evidence_for_saved(&reference, foreign.id).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)));
    let before = outbox.status(8, None).await.unwrap().entries.len();
    let error = outbox
        .reserve_saved("other-source", &fixture.manifest.request, foreign)
        .await
        .err()
        .expect("another owner cannot reserve the selected focus");
    assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)));
    assert_eq!(outbox.status(8, None).await.unwrap().entries.len(), before);
}
