//! Desktop updates capability; native work remains with the existing Workspace owner.
use super::localization::AppLang;
use culprit_model::error::{Error, ErrorCode, FailureClass, HttpFailure, IoFailure, Result, StorageCode};
use std::sync::Mutex;
use std::time::Duration;
use tauri::Emitter;
use tauri::{AppHandle, State};
use tauri_plugin_updater::Update;
use tauri_plugin_updater::UpdaterExt;

/// A newer release the last check found, kept for the install.
#[derive(Default)]
pub(crate) struct PendingUpdate(Mutex<Option<Update>>);
/// A newer release than this build: its version, and its notes when it has some.
#[derive(serde::Serialize)]
pub(crate) struct UpdateInfo {
    version: String,
    current: String,
    notes: Option<String>,
}
#[derive(Clone, serde::Serialize)]
pub(crate) struct UpdateProgress {
    downloaded: u64,
    total: Option<u64>,
}
fn classify_updater_error(
    error: &tauri_plugin_updater::Error,
    installing: bool,
) -> (&'static str, Option<FailureClass>) {
    match error {
        tauri_plugin_updater::Error::EmptyEndpoints => ("no update endpoint is configured", None),
        tauri_plugin_updater::Error::InsecureTransportProtocol => ("the update endpoint must use HTTPS", None),
        tauri_plugin_updater::Error::ReleaseNotFound => ("no published release metadata was found", None),
        tauri_plugin_updater::Error::Minisign(_) | tauri_plugin_updater::Error::Base64(_) => {
            ("the update signature couldn't be verified", None)
        }
        tauri_plugin_updater::Error::Semver(_) | tauri_plugin_updater::Error::Serialization(_) => {
            ("the release metadata is invalid", None)
        }
        tauri_plugin_updater::Error::BinaryNotFoundInArchive => ("the update archive is incomplete", None),
        tauri_plugin_updater::Error::Reqwest(err) => {
            if let Some(status) = err.status() {
                let code = status.as_u16();
                let reason = match code {
                    401 | 403 => "the update server rejected authentication",
                    404 => "the update package wasn't found",
                    429 => "the update server rate-limited the request",
                    500..=599 => "the update server returned an error",
                    _ => "the update server rejected the request",
                };
                (reason, Some(FailureClass::Http(HttpFailure::from_status(code))))
            } else if err.is_timeout() {
                ("the update server timed out", None)
            } else if err.is_connect() {
                ("couldn't connect to the update server", None)
            } else if err.is_redirect() {
                ("the update server redirected too many times", None)
            } else if err.is_decode() || err.is_body() {
                ("the update response couldn't be read", None)
            } else {
                ("the update request failed", None)
            }
        }
        tauri_plugin_updater::Error::Io(io) => {
            let kind = IoFailure::from(io.kind());
            let code = io.raw_os_error().filter(|&n| n > 0).map(StorageCode::Os);
            let reason = match kind {
                IoFailure::Permission => "permission was denied",
                IoFailure::Full => "not enough disk space is available",
                IoFailure::NotFound => "a required update file wasn't found",
                IoFailure::Corrupt => "the update archive is corrupted",
                IoFailure::Other => "a local file operation failed",
            };
            (reason, Some(FailureClass::Io { kind, code }))
        }
        _ if installing => ("the update installer failed", None),
        _ => ("the update check failed", None),
    }
}

fn check_failed_error(error: &tauri_plugin_updater::Error) -> Error {
    let (reason, class) = classify_updater_error(error, false);
    let out =
        Error::new(ErrorCode::ConnectionFailed, culprit_model::message!("ui.updates.check_failed", error = reason));
    match class {
        Some(class) => out.with_class(class),
        None => out,
    }
}

fn install_failed_error(error: &tauri_plugin_updater::Error) -> Error {
    let (reason, class) = classify_updater_error(error, true);
    let out = Error::new(ErrorCode::Internal, culprit_model::message!("ui.updates.install_failed", error = reason));
    match class {
        Some(class) => out.with_class(class),
        None => out,
    }
}

/// Updates come from the latest published release's `latest.json` (tauri.conf.json), or from
/// CULPRIT_UPDATE_ENDPOINT for a mirror or a test. Whatever serves it, an update installs only when its signature
/// matches the public key built into the app.
fn updater(app: &AppHandle) -> Result<tauri_plugin_updater::Updater> {
    let mut builder = app.updater_builder().timeout(Duration::from_secs(30));
    if let Ok(endpoint) = std::env::var("CULPRIT_UPDATE_ENDPOINT") {
        let url =
            endpoint.parse().map_err(|_| Error::invalid(culprit_model::message!("ui.updates.endpoint_invalid")))?;
        builder = builder.endpoints(vec![url]).map_err(|e| check_failed_error(&e))?;
    }
    builder.build().map_err(|e| check_failed_error(&e))
}
/// Whether a newer release is out. Only ever asked by the app itself, at most once a day, or when the person checks.
#[tauri::command]
pub(crate) async fn check_update(
    app: AppHandle,
    lang: AppLang<'_>,
    pending: State<'_, PendingUpdate>,
) -> Result<Option<UpdateInfo>> {
    lang.current()
        .run_async(async {
            let update = updater(&app)?.check().await.map_err(|e| check_failed_error(&e))?;
            let info = update.as_ref().map(|u| UpdateInfo {
                version: u.version.clone(),
                current: u.current_version.clone(),
                notes: u.body.clone().filter(|b| !b.trim().is_empty()),
            });
            *pending.0.lock().unwrap_or_else(|e| e.into_inner()) = update;
            Ok(info)
        })
        .await
}
/// Downloads the update the last check found, verifies its signature and installs it, reporting progress as
/// `update-progress`. The app keeps running the old version until `restart_app`, when the person chooses.
#[tauri::command]
pub(crate) async fn install_update(app: AppHandle, lang: AppLang<'_>, pending: State<'_, PendingUpdate>) -> Result<()> {
    lang.current()
        .run_async(async {
            let update = pending
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .ok_or_else(|| Error::not_found(culprit_model::message!("ui.updates.no_pending")))?;
            let mut downloaded = 0u64;
            let mut reported = 0u64;
            update
                .download_and_install(
                    |chunk, total| {
                        downloaded += chunk as u64;
                        // About a hundred events for the whole download, not one per chunk.
                        let step = total.map_or(256 * 1024, |t| (t / 100).max(1));
                        if downloaded - reported >= step || total == Some(downloaded) {
                            reported = downloaded;
                            let _ = app.emit("update-progress", UpdateProgress { downloaded, total });
                        }
                    },
                    || {},
                )
                .await
                .map_err(|e| install_failed_error(&e))?;
            Ok(())
        })
        .await
}
#[tauri::command]
pub(crate) fn restart_app(app: AppHandle) {
    app.restart();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn updater_errors_use_clean_diagnostic_reasons_without_echoing_raw_details() {
        culprit_model::i18n::scope("en", || {
            let io_secret = tauri_plugin_updater::Error::Io(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "/Users/private-canary/Library/Caches/https://mirror.internal/latest.json?token=secret-token",
            ));
            let check = check_failed_error(&io_secret);
            assert_eq!(check.code, ErrorCode::ConnectionFailed);
            assert_eq!(check.message, "Couldn't check for updates: permission was denied");
            assert_eq!(
                check.diagnostic().and_then(|d| d.class),
                Some(FailureClass::Io { kind: IoFailure::Permission, code: None })
            );

            let install = install_failed_error(&io_secret);
            assert_eq!(install.code, ErrorCode::Internal);
            assert_eq!(install.message, "Couldn't install the update: permission was denied");

            let bad_json = tauri_plugin_updater::Error::Serialization(
                serde_json::from_str::<serde_json::Value>("https://mirror.internal/?token=secret-token").unwrap_err(),
            );
            let metadata_error = check_failed_error(&bad_json);
            assert_eq!(metadata_error.message, "Couldn't check for updates: the release metadata is invalid");

            for (err, expected) in [
                (
                    tauri_plugin_updater::Error::EmptyEndpoints,
                    "Couldn't check for updates: no update endpoint is configured",
                ),
                (
                    tauri_plugin_updater::Error::InsecureTransportProtocol,
                    "Couldn't check for updates: the update endpoint must use HTTPS",
                ),
                (
                    tauri_plugin_updater::Error::ReleaseNotFound,
                    "Couldn't check for updates: no published release metadata was found",
                ),
                (
                    tauri_plugin_updater::Error::BinaryNotFoundInArchive,
                    "Couldn't check for updates: the update archive is incomplete",
                ),
            ] {
                let mapped = check_failed_error(&err);
                assert_eq!(mapped.message, expected);
            }

            for sensitive in ["private-canary", "mirror.internal", "secret-token"] {
                assert!(!check.message.contains(sensitive));
                assert!(!install.message.contains(sensitive));
                assert!(!metadata_error.message.contains(sensitive));
            }
        });
    }
}
