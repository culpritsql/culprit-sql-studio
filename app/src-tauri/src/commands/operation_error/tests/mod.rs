use super::*;
use crate::commands::{activity::read_live, editor::run_read_or_statement, reports::scan_report};
use culprit_core::error::{DatabaseCode, DatabaseFailure};
use culprit_core::{AuthKind, ErrorCode, ProviderAcquisitionReport};
use culprit_workspace::{NewConnection, ProviderConstructionPolicy, ProviderRegistration, Workspace};
use serde_json::Value;
use std::{path::Path, sync::Arc};

const MARKER: &str = "desktop_sample_orders";
const SERVER_SENTENCE: &str = "relation \"desktop_sample_orders\" does not exist";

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
            culprit_core::engine_ids::POSTGRES,
            ProviderRegistration::new(
                Arc::new(|_, _| Err(database_failure())),
                ProviderConstructionPolicy::DeferredNativeWork,
                Vec::new(),
            )
            .unwrap(),
        );
    workspace
        .add_connection(NewConnection {
            name: "shop".into(),
            input: "postgres://reader@example.invalid/shop".into(),
            auth: Some(AuthKind::None),
            ..Default::default()
        })
        .unwrap();

    let error = run_read_or_statement(&workspace, "shop", "SELECT 1", 10, None, Some(true)).await.err().unwrap();
    let public = serde_json::to_value(database_failure()).unwrap();
    assert_eq!(check_wire_detail(tauri::ipc::InvokeError::from(error).0), public);
    let Ok(scan) = scan_report(&workspace, "shop", None, None, Some(true), None).await else {
        panic!("a native scan failure travels inside a successful IPC result");
    };
    let wire = check_wire_detail(serde_json::to_value(scan).unwrap());
    assert_eq!(wire["kind"], "failed");
    assert_eq!(wire["error"], public);
    assert!(wire.get("acquisition").is_some());
    assert_eq!(wire["recovery_route"]["connection_id"], workspace.connection_id("shop").unwrap());
    assert_eq!(wire["recovery_route"]["name"], "shop");
    assert!(wire["recovery_route"]["revision"].as_str().is_some_and(|revision| !revision.is_empty()));
    for asked_for in [None, Some(false)] {
        let error = read_live(&workspace, "shop", asked_for).await.err().unwrap();
        let background = tauri::ipc::InvokeError::from(error).0;
        assert_eq!(background, public);
        assert!(!background.to_string().contains(MARKER));
        let Ok(attempt) = scan_report(&workspace, "shop", None, None, asked_for, None).await else {
            panic!("a background scan also returns the failure inside a successful IPC result");
        };
        let background = serde_json::to_value(attempt).unwrap();
        assert_eq!(background["error"], public);
        assert!(background.get("native_detail").is_none());
        assert!(!background.to_string().contains(MARKER));
    }
    let live = read_live(&workspace, "shop", Some(true)).await.err().unwrap();
    assert_eq!(check_wire_detail(tauri::ipc::InvokeError::from(live).0), public);
    assert!(workspace.latest_report("shop", None).unwrap().is_none());
    assert_disk_excludes_detail(&directory);
    drop(workspace);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn desktop_projection_preserves_the_base_shape_without_a_native_failure() {
    let error = Error::invalid("Invalid operation");
    let expected = serde_json::to_value(&error).unwrap();
    assert_eq!(tauri::ipc::InvokeError::from(DesktopError::for_call(Some(true))(error)).0, expected);

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json");
    let report = culprit_workspace::reading::open_in(&path, &culprit_portable_roster::builtin_roster()).unwrap();
    let probe = ObservedProbeAttempt {
        outcome: ProbeOutcome::Connected { server: report.snapshot.server.clone() },
        acquisition: ProviderAcquisitionReport::Unavailable { reason: "sample".into() },
    };
    let expected = serde_json::to_value(&probe).unwrap();
    assert_eq!(serde_json::to_value(DesktopAttempt::probe(probe, Some(true))).unwrap(), expected);
    let success = ObservedScanAttempt::Complete { report: Box::new(report) };
    let expected = serde_json::to_value(&success).unwrap();
    assert_eq!(serde_json::to_value(DesktopAttempt::scan(success, Some(true), None)).unwrap(), expected);
}

#[test]
fn desktop_release_filters_controls_like_cli_while_preserving_newlines_and_tabs() {
    let raw = "shop\u{001b}[31m\u{0085}\u{007f}\n\torders\r\0";
    let error = database_failure().attach_native_detail(raw.into());
    let reply = tauri::ipc::InvokeError::from(DesktopError::for_call(Some(true))(error)).0;
    assert_eq!(reply["native_detail"], "Native database detail: shop[31m\n\torders");
}
