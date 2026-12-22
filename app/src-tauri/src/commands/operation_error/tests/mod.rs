use super::*;
use crate::commands::{
    activity::read_live, connections::SavedConnectionTarget, editor::run_read_or_statement, reports::scan_report,
};
use culprit_core::ProviderAcquisitionReport;
use culprit_model::error::{DatabaseCode, DatabaseFailure};
use culprit_model::{AuthKind, error::ErrorCode};
use culprit_model::{error::Error, reports::provider_acquisition::ProbeOutcome};
use culprit_workspace::{NewConnection, ProviderConstructionPolicy, ProviderRegistration, Workspace};
use serde_json::Value;
use std::{path::Path, sync::Arc};

const MARKER: &str = "desktop_sample_orders";
const SERVER_SENTENCE: &str = "relation \"desktop_sample_orders\" does not exist";

fn displayed_shop(ws: &Workspace) -> SavedConnectionTarget {
    serde_json::from_value(serde_json::json!({
        "name": "shop", "preference_scope": ws.connections().get("shop").unwrap().preference_scope,
    }))
    .unwrap()
}

fn database_failure() -> Error {
    Error::database(ErrorCode::QueryFailed, DatabaseFailure::MissingObject, DatabaseCode::sql_state("42P01"))
        .attach_native_detail(SERVER_SENTENCE.into())
}

fn check_wire_detail(mut wire: Value) -> Value {
    let detail = wire.as_object_mut().unwrap().remove("native_detail").unwrap();
    assert_eq!(detail, format!("Native database detail: {SERVER_SENTENCE}"));
    assert!(!wire.to_string().contains(MARKER));
    wire
}

fn assert_disk_excludes_detail(directory: &Path) {
    for entry in directory.read_dir().unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            assert_disk_excludes_detail(&entry.path());
        } else if kind.is_file() {
            assert!(
                !std::fs::read(entry.path()).unwrap().windows(MARKER.len()).any(|bytes| bytes == MARKER.as_bytes())
            );
        }
    }
}

#[tokio::test]
async fn desktop_read_and_failed_scan_release_native_detail_only_on_the_wire() {
    let directory = std::env::temp_dir().join(format!("culprit-app-operation-error-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let workspace = Workspace::open_in(&directory, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            culprit_portable_roster::engine_ids::POSTGRES,
            ProviderRegistration::new(
                culprit_portable_roster::engine_ids::POSTGRES,
                Arc::new(|_, _| Err(database_failure())),
                ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "shop".into(),
            input: "postgres://reader@example.invalid/shop".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();

    let error = run_read_or_statement(&workspace, &displayed_shop(&workspace), "SELECT 1", 10, None, Some(true))
        .await
        .err()
        .unwrap();
    let public = serde_json::to_value(database_failure()).unwrap();
    assert_eq!(check_wire_detail(tauri::ipc::InvokeError::from(error).0), public);
    let Ok(scan) = scan_report(&workspace, &displayed_shop(&workspace), None, None, Some(true), None).await else {
        panic!("a native scan failure travels inside a successful IPC result");
    };
    let wire = check_wire_detail(serde_json::to_value(scan).unwrap());
    assert_eq!(wire["kind"], "failed");
    assert_eq!(wire["error"], public);
    assert!(wire.get("acquisition").is_some());
    assert_eq!(wire["recovery_route"]["connection_id"], workspace.connections().id("shop").unwrap());
    assert_eq!(wire["recovery_route"]["name"], "shop");
    assert!(wire["recovery_route"]["revision"].as_str().is_some_and(|revision| !revision.is_empty()));
    for asked_for in [None, Some(false)] {
        let error = read_live(&workspace, "shop", asked_for).await.err().unwrap();
        let background = tauri::ipc::InvokeError::from(error).0;
        assert_eq!(background, public);
        assert!(!background.to_string().contains(MARKER));
        let Ok(attempt) = scan_report(&workspace, &displayed_shop(&workspace), None, None, asked_for, None).await
        else {
            panic!("a background scan also returns the failure inside a successful IPC result");
        };
        let background = serde_json::to_value(attempt).unwrap();
        assert_eq!(background["error"], public);
        assert!(background.get("native_detail").is_none());
        assert!(!background.to_string().contains(MARKER));
    }
    let live = read_live(&workspace, "shop", Some(true)).await.err().unwrap();
    assert_eq!(check_wire_detail(tauri::ipc::InvokeError::from(live).0), public);
    assert!(workspace.reports().latest("shop", Default::default()).unwrap().is_none());
    assert_disk_excludes_detail(&directory);
    drop(workspace);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn desktop_fenced_rescan_explains_the_original_target_after_an_in_place_edit() {
    use culprit_model::error_detail::CollectionStop;
    use culprit_workspace::{CurrentRecoveryTarget, RecoveryLabel, ScanRecoveryRoute, store::Store};
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn scan_wire(ws: &Workspace, retry: Option<&ScanRecoveryRoute>) -> Value {
        let attempt =
            scan_report(ws, &displayed_shop(ws), None, None, Some(false), retry).await.unwrap_or_else(|error| {
                panic!("expected a desktop scan attempt, got {}", serde_json::to_value(error).unwrap())
            });
        serde_json::to_value(attempt).unwrap()
    }

    let directory = std::env::temp_dir().join(format!("culprit-app-recovery-target-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let factories = Arc::new(AtomicUsize::new(0));
    let calls = factories.clone();
    let ws = Workspace::open_in(&directory, Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            culprit_portable_roster::engine_ids::POSTGRES,
            ProviderRegistration::new(
                culprit_portable_roster::engine_ids::POSTGRES,
                Arc::new(move |_, _| {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        return Err(CollectionStop::CancellationUnconfirmed.error());
                    }
                    Err(database_failure())
                }),
                ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
    ws.connections()
        .add(NewConnection {
            name: "shop".into(),
            input: "postgres://reader@original.fixture.invalid:5432/shop".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let original_wire = scan_wire(&ws, None).await;
    assert_eq!(original_wire["kind"], "native-work-unconfirmed");
    let first: ScanRecoveryRoute = serde_json::from_value(original_wire["recovery_route"].clone()).unwrap();

    Store::new(ws.paths())
        .update("shop", |row| {
            row.host = "replacement.fixture.invalid".into();
        })
        .unwrap();
    let fenced = scan_wire(&ws, None).await;
    let second: ScanRecoveryRoute = serde_json::from_value(fenced["recovery_route"].clone()).unwrap();
    assert_eq!(first.connection_id, second.connection_id);
    assert_ne!(first.revision, second.revision);
    assert_eq!(fenced["error"]["detail"]["collection-stopped"], "cancellation-unconfirmed");
    let recovery = ws.scan_recovery_status(&second).await.unwrap();
    assert!(!recovery.can_retry);
    let original = recovery.record.original_target.unwrap();
    assert_eq!(original.host, RecoveryLabel::from_configured("original.fixture.invalid"));
    assert_eq!(original.route, first);
    let observation = recovery.record.status.observation_id.unwrap();
    let mut replacement = original.clone();
    replacement.route = second.clone();
    replacement.host = RecoveryLabel::from_configured("replacement.fixture.invalid");
    assert!(ws.acknowledge_scan_quiescence(&replacement, &observation).await.is_err());
    let store = ws.paths().connections_file();
    let declaration = std::fs::read(&store).unwrap();
    std::fs::write(&store, "[malformed declaration").unwrap();
    let unknown = ws.scan_recovery_status(&second).await.unwrap();
    assert_eq!(unknown.current_target, CurrentRecoveryTarget::Unknown);
    assert!(!unknown.can_retry);
    assert_eq!(unknown.record.original_target.as_ref(), Some(&original));
    assert_eq!(unknown.record.status.observation_id.as_deref(), Some(observation.as_str()));
    ws.acknowledge_scan_quiescence(&original, &observation).await.unwrap();

    std::fs::write(&store, declaration).unwrap();
    let refused = scan_wire(&ws, Some(&first)).await;
    assert_eq!(refused["error"]["detail"]["collection-stopped"], "source-changed");
    assert_eq!(factories.load(Ordering::SeqCst), 1);
    let fresh = scan_wire(&ws, None).await;
    assert_eq!(fresh["recovery_route"], fenced["recovery_route"]);
    assert_eq!(factories.load(Ordering::SeqCst), 2);
    drop(ws);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn desktop_projection_preserves_the_base_shape_without_a_native_failure() {
    let error = Error::invalid("Invalid operation");
    let expected = serde_json::to_value(&error).unwrap();
    assert_eq!(tauri::ipc::InvokeError::from(DesktopError::for_call(Some(true))(error)).0, expected);

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json");
    let roster = culprit_portable_roster::builtin_roster();
    let report = culprit_workspace::reading::open_in(&path, &roster).unwrap();
    let probe = ObservedProbeAttempt {
        outcome: ProbeOutcome::Connected { server: report.snapshot.server.clone() },
        acquisition: ProviderAcquisitionReport::Unavailable { reason: "sample".into() },
    };
    let owner = roster.require(&report.snapshot.server.engine).unwrap();
    let present = culprit_model::AdvicePresentation::granted_for(owner);
    let expected = culprit_model::present_json_value(&probe, present).unwrap();
    assert_eq!(serde_json::to_value(DesktopAttempt::probe(probe, Some(true), &roster).unwrap()).unwrap(), expected);
    let success = ObservedScanAttempt::Complete { report: Box::new(report) };
    let expected = culprit_model::present_json_value(&success, present).unwrap();
    assert_eq!(
        serde_json::to_value(DesktopAttempt::scan(success, Some(true), None, &roster).unwrap()).unwrap(),
        expected
    );
}

#[test]
fn desktop_release_filters_controls_like_cli_while_preserving_newlines_and_tabs() {
    let raw = "shop\u{001b}[31m\u{0085}\u{007f}\n\torders\r\0";
    let error = database_failure().attach_native_detail(raw.into());
    let reply = tauri::ipc::InvokeError::from(DesktopError::for_call(Some(true))(error)).0;
    assert_eq!(reply["native_detail"], "Native database detail: shop[31m\n\torders");
}
