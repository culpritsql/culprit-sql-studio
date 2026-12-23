use super::*;
use culprit_native_collector::collector::{
    analytical::test_support::LocalCaptureFixture, outbox::CompletedCaptureBudget,
};
use culprit_workspace::OutboxCaptureReader;
use culprit_workspace::fixture_admission::cases::MetadataLockContextCase;
use culprit_workspace::fixture_admission::recorded::metadata_lock_context_evidence;
#[tokio::test]
async fn authenticated_ticket_context_uses_the_existing_local_tool_and_preserves_candidate_only_roles() {
    for case in [MetadataLockContextCase::Mysql, MetadataLockContextCase::Mariadb, MetadataLockContextCase::Prefix] {
        let (source, rows) = metadata_lock_context_evidence(case);
        let mut host =
            Host::with_saved_connection(culprit_portable_roster::engine_ids::MYSQL, "mysql://reader@localhost/fixture");
        let admitted = host.server.ws.agent_read("local-evidence").unwrap();
        let saved = admitted.local_capture_route();
        let route =
            culprit_native_collector::collector::outbox::CaptureRoute { id: saved.id, generation: saved.generation };
        let fixture =
            LocalCaptureFixture::with_shutdown_on(source, rows, culprit_protocol::SourceShutdown::Quiescent, route)
                .await;
        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        host.server = host.server.clone().with_local_captures(Arc::new(reader));
        let raw_args = json!({"connection":"local-evidence","observation_id":fixture.manifest.capture.observation_id,"analysis":"blocking"});
        let raw_result = host.server.handle("fixture", "analyze_capture", raw_args.as_object().unwrap().clone()).await;
        assert_eq!(raw_result.is_error, Some(true), "{case:?}");
        assert_eq!(body(&raw_result)["error"]["code"], "not_found", "{case:?}");
        let token = host
            .server
            .ws
            .agent_read("local-evidence")
            .unwrap()
            .identity_masker()
            .unwrap()
            .mask(culprit_model::SensitiveKind::ObservationId, &fixture.manifest.capture.observation_id);
        let args = json!({"connection":"local-evidence","observation_id":token,"analysis":"blocking"});
        let result = host.server.handle("fixture", "analyze_capture", args.as_object().unwrap().clone()).await;
        assert_ne!(result.is_error, Some(true), "{case:?}");
        let value = body(&result);
        let report = &value["blocking"]["metadata_queue"];
        assert_eq!(report["evidence"]["status"], "unavailable");
        assert_eq!(report["evidence"]["cascades"], json!([]));
        assert!(
            report["evidence"]["issues"].as_array().unwrap().iter().any(|issue| issue == "pending-blocker-not-exposed")
        );
        assert_eq!(
            report["evidence"]["candidates"].as_array().unwrap().len(),
            if case == MetadataLockContextCase::Prefix { 0 } else { 1 }
        );
        assert_eq!(value["blocking"]["original_authenticated"], true);
        assert_eq!(value["blocking"]["relationships"], json!([]));
        assert!(!value.to_string().contains("mdl-private-canary"));
    }
}
