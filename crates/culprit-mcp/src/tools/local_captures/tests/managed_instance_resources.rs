use super::*;
use culprit_workspace::OutboxCaptureReader;
use culprit_workspace::capture_fixtures::managed_instance_resources::ManagedInstanceResourceCase;
use culprit_workspace::capture_fixtures::managed_instance_resources::managed_instance_resource_case;
use culprit_workspace::collector::analytical::test_support::LocalCaptureFixture;
use culprit_workspace::collector::outbox::CompletedCaptureBudget;
#[tokio::test]
async fn selected_local_history_uses_canonical_values_and_preserves_all_three_clock_scopes() {
    for case in ManagedInstanceResourceCase::ALL {
        let (source, rows) = managed_instance_resource_case(case);
        let mut host = Host::new();
        let admitted = host.server.ws.agent_read("local-evidence").unwrap();
        let saved = admitted.local_capture_route();
        let route = culprit_workspace::collector::outbox::CaptureRoute { id: saved.id, generation: saved.generation };
        let fixture = LocalCaptureFixture::with_shutdown_on(
            source,
            rows,
            culprit_core::telemetry::SourceShutdown::Quiescent,
            route,
        )
        .await;
        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        host.server = host.server.clone().with_local_captures(Arc::new(reader));
        let raw_args = json!({"connection":"local-evidence","observation_id":fixture.manifest.capture.observation_id,"analysis":"managed_instance_resources"});
        let raw_result = host.server.handle("fixture", "analyze_capture", raw_args.as_object().unwrap().clone()).await;
        assert_eq!(raw_result.is_error, Some(true), "{case:?}");
        assert_eq!(body(&raw_result)["error"]["code"], "not_found", "{case:?}");
        let token = host
            .server
            .ws
            .agent_read("local-evidence")
            .unwrap()
            .identity_masker()
            .mask(culprit_model::SensitiveKind::ObservationId, &fixture.manifest.capture.observation_id);
        let args =
            json!({"connection":"local-evidence","observation_id":token,"analysis":"managed_instance_resources"});
        let result = host.server.handle("fixture", "analyze_capture", args.as_object().unwrap().clone()).await;
        assert_ne!(result.is_error, Some(true), "{case:?}");
        let value = body(&result);
        let report = &value["managed_instance_resources"];
        assert_eq!(value["historical_context"], true);
        assert_eq!(report["from"], "2020-01-01T06:00:00Z");
        assert_eq!(report["observed_at"], "2020-01-01T06:10:00Z");
        assert_eq!(value["collected_from"], fixture.manifest.started_at);
        assert_ne!(value["collected_from"], report["from"]);
        for private in [
            "current_reader",
            "private-current-machine",
            "private-current-instance",
            "private-current-process",
            "manifest_sha256",
            "payload_sha256",
        ] {
            assert!(!value.to_string().contains(private), "{private}");
        }
    }
}
