use super::*;
use crate::collector::delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};
use crate::collector::fleet::investigations::evidence::resolve_optional_evidence;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_model::ErrorDetail;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::plan::digest;
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::batch_id;
use tokio_util::sync::CancellationToken;

fn absent(reference: &DiagnosticEvidenceRef) -> DiagnosticEvidenceRef {
    let mut reference = reference.clone();
    reference.capture.observation_id = "retired-native-cost-capture".into();
    reference.batch_id = batch_id(&reference.capture.observation_id, reference.stream).unwrap();
    assert!(reference.is_valid());
    reference
}

async fn only_incident(harness: &Harness) -> DiagnosticEpisode {
    let page = harness.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    let [checkpoint] = page.checkpoints.as_slice() else { panic!("one database") };
    let [episode] = checkpoint.episodes.as_slice() else { panic!("one incident") };
    episode.clone()
}

#[tokio::test]
async fn an_incident_says_once_that_the_measured_cost_of_its_question_is_missing_and_the_server_is_not_asked() {
    let mut harness = Harness::new(1).await;
    let RecipeAdmission::Measured(receipt) = &mut harness.backend.recipe.admission else { panic!() };
    receipt.evidence = absent(&receipt.evidence);
    let before = only_incident(&harness).await;
    let mut told = vec![];
    for _ in 0..2 {
        assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty());
        told.push(only_incident(&harness).await);
    }
    assert_eq!(told[0].issue, Some(DiagnosticAnalysisIssue::EvidenceUnavailable));
    assert!(told[0].analysis.needs_work());
    assert_eq!((told[0].revision, &told[0].latest), (before.revision.checked_next().unwrap(), &before.latest));
    assert_eq!(told[1], told[0], "the next round has nothing to add");
    assert!(harness.journal.focused_intents().await.unwrap().is_empty());
    assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 0);
    assert_eq!(harness.backend.calls.opened.load(Ordering::SeqCst), 0);
    assert_eq!(harness.backend.calls.captured.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_uncommitted_archive_capture_is_temporarily_unavailable_without_becoming_cancellation_or_native_work() {
    let archive = tempfile::tempdir().unwrap();
    let contract =
        Contract::new("pipeline".into(), "shard".into(), "file:warehouse".into(), digest(b"optional-evidence-schema"))
            .unwrap();
    let recovery = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&archive.path().join("recovery")),
        contract,
    )
    .await
    .unwrap();
    let owner = recovery.acquire().await.unwrap();
    let mut harness = Harness::with_recovery_store(1, Some(&owner)).await;
    let RecipeAdmission::Measured(receipt) = &harness.backend.recipe.admission else { panic!() };
    let reference = absent(&receipt.evidence);
    assert_eq!(
        recovery.capture_manifest(&reference.capture).await.unwrap_err().detail,
        Some(ErrorDetail::Delivery(DeliveryProblem::NotReady))
    );
    let cancellation = CancellationToken::new();
    assert!(
        resolve_optional_evidence(&mut harness.outbox, "saved-source", &reference, Some(&recovery), &cancellation)
            .await
            .unwrap()
            .is_none()
    );
    assert!(!cancellation.is_cancelled());
    assert!(harness.journal.focused_intents().await.unwrap().is_empty());
    assert_eq!(harness.backend.calls.opened.load(Ordering::SeqCst), 0);
    assert_eq!(harness.backend.calls.captured.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_forged_optional_receipt_costs_its_question_before_cost_verification_or_source_work() {
    let mut harness = Harness::new(1).await;
    let RecipeAdmission::Measured(receipt) = &mut harness.backend.recipe.admission else { panic!() };
    receipt.evidence.payload_sha256 = digest(b"forged native experiment payload").into();
    assert!(harness.prepare(&CancellationToken::new()).await.unwrap().is_empty());
    assert_eq!(failed_questions(&harness.outbox), 1);
    assert_eq!(harness.backend.verified.load(Ordering::SeqCst), 0);
    assert_eq!(harness.backend.calls.opened.load(Ordering::SeqCst), 0);
    assert_eq!(harness.backend.calls.captured.load(Ordering::SeqCst), 0);
    assert!(harness.journal.focused_intents().await.unwrap().is_empty());
}
