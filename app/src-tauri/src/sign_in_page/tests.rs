use super::*;
use culprit_model::i18n::scope_async;
use culprit_model::message;

const DEVICE_URL: &str = "https://microsoft.com/devicelogin";

fn prompt(url: &str) -> DeviceCodePrompt {
    DeviceCodePrompt {
        user_code: "private-device-code".into(),
        verification_uri: url.into(),
        message: "private-route-canary".into(),
        expires_in_secs: 300,
    }
}

fn waiting(url: &str) -> SignIn {
    let sign_in = SignIn::default();
    sign_in.update(&SignInEvent::Code { prompt: prompt(url) });
    sign_in
}

fn status(code: u32) -> ExitStatus {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        ExitStatus::from_raw((code as i32) << 8)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::ExitStatusExt;
        ExitStatus::from_raw(code)
    }
}

#[tokio::test]
async fn only_an_existing_allowed_pending_page_can_reach_one_direct_launcher_call() {
    for url in [
        DEVICE_URL,
        "https://WWW.MICROSOFT.COM/",
        "https://login.microsoftonline.com/common",
        "https://login.microsoft.com/",
        "https://aka.ms/devicelogin",
    ] {
        let calls = std::cell::Cell::new(0);
        let sign_in = waiting(url);
        sign_in
            .open_with(|request| async {
                calls.set(calls.get() + 1);
                let opener = command(std::env::current_exe().unwrap(), GUI_ENV);
                let direct = request.page.attach_to(opener);
                assert_eq!(direct.get_args().collect::<Vec<_>>(), [OsStr::new(url)]);
                assert!(direct.get_envs().all(|(name, _)| GUI_ENV.iter().any(|key| name == OsStr::new(key))));
                Ok(status(0))
            })
            .await
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(sign_in.pending.borrow().as_ref().unwrap().address, url);
    }
}

async fn refused(sign_in: &SignIn) -> Error {
    let error = sign_in.open_with(|_| async { panic!("no active page should reach the opener") }).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound);
    assert_eq!(error.message_source().render(), culprit_model::t!("ui.sign_in_dialog.no_pending"));
    error
}

#[tokio::test]
async fn unapproved_routes_and_device_material_are_never_passed_to_an_opener() {
    for url in [
        "http://microsoft.com/",
        "https://microsoft.com.evil.invalid/",
        "https://microsoft.com@evil.invalid/",
        "https://microsoft.com:443/",
        "https://microsoft.com\\@evil.invalid/",
        "https://evil.invalid/",
        "file:///private",
        ";not-a-command",
        "https://microsoft.com/devicelogin?private-route-canary",
        "https://microsoft.com/devicelogin?user_code=private-device-code",
        "https://microsoft.com/devicelogin#private-device-code",
        "https://login.microsoftonline.com/private-device-code",
        "https://aka.ms/some-other-page",
        "https://microsoft.com/devicelogin\\private-device-code",
        "https://microsoft.com/devicelogin\n",
    ] {
        let error = refused(&waiting(url)).await;
        let wire = serde_json::to_string(&error).unwrap();
        assert!(!wire.contains(url));
        assert!(!wire.contains("private-route-canary") && !wire.contains("private-device-code"));
    }
    let error = scope_async("en", async { refused(&SignIn::default()).await }).await;
    assert_eq!(error.message, "No sign-in is waiting");
}

#[tokio::test]
async fn launcher_spawn_failure_keeps_existing_english_and_does_not_consume_the_pending_prompt() {
    scope_async("en", async {
        let sign_in = waiting(DEVICE_URL);
        let error = sign_in.open_with(|request| request.launch(std::future::ready(Ok(None)))).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
        assert_eq!(error.message, "Could not open the browser: opener unavailable");
        assert!(error.detail.is_none() && error.hint.is_none());
        assert!(sign_in.pending.borrow().is_some());
        sign_in.open_with(|_| async { Ok(status(0)) }).await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn lookup_errors_and_timeouts_are_generic_and_allow_another_attempt() {
    let sign_in = waiting(DEVICE_URL);
    let native = Error::internal(message!("engine.brief.no_finding", id = "private-route-canary"));
    let error = sign_in.open_with(|request| request.launch(std::future::ready(Err(native)))).await.unwrap_err();
    assert_eq!(error.message, culprit_model::t!("ui.sign_in_dialog.browser_unavailable"));
    assert!(!serde_json::to_string(&error).unwrap().contains("private-route-canary"));
    let timeout = sign_in.open_with(|_| async { Err(StatusError::TimedOut) }).await.unwrap_err();
    assert_eq!(timeout.code, ErrorCode::Timeout);
    assert_eq!(timeout.message, culprit_model::t!("ui.sign_in_dialog.browser_timeout"));
    let stopped = sign_in.open_with(|_| async { Err(StatusError::Stopped) }).await.unwrap_err();
    assert_eq!(stopped.message, culprit_model::t!("ui.sign_in_dialog.browser_stopped"));
    sign_in.open_with(|_| async { Ok(status(0)) }).await.unwrap();
}

#[tokio::test]
async fn cancellation_completion_and_replacement_retire_pending_work_even_for_the_same_address() {
    for event in [
        None,
        Some(SignInEvent::Done),
        Some(SignInEvent::Failed { message: "private-route-canary".into() }),
        Some(SignInEvent::Code { prompt: prompt(DEVICE_URL) }),
    ] {
        let sign_in = waiting(DEVICE_URL);
        let call = sign_in.open_with(|request| request.launch(std::future::pending()));
        tokio::pin!(call);
        tokio::select! {
            biased;
            _ = &mut call => panic!("a pending lookup cannot open the browser"),
            () = std::future::ready(()) => {}
        }
        if let Some(event) = &event {
            sign_in.update(event);
        } else {
            sign_in.cancel();
        }
        let result = tokio::time::timeout(Duration::from_secs(2), &mut call).await.expect("retired lookup");
        assert_eq!(result.unwrap_err().code, ErrorCode::NotFound);
        if matches!(event, Some(SignInEvent::Code { .. })) {
            sign_in.open_with(|_| async { Ok(status(0)) }).await.unwrap();
        } else {
            refused(&sign_in).await;
        }
    }
}

#[tokio::test]
async fn an_expired_code_and_an_invalid_replacement_never_leave_the_old_page_pending() {
    let sign_in = waiting(DEVICE_URL);
    for expires_in_secs in [0, u64::MAX] {
        let mut code = prompt(DEVICE_URL);
        code.expires_in_secs = expires_in_secs;
        sign_in.update(&SignInEvent::Code { prompt: code });
        refused(&sign_in).await;
    }
    sign_in.pending.send_replace(Some(PendingPage { address: DEVICE_URL.into(), expires_at: Instant::now() }));
    refused(&sign_in).await;
    sign_in.update(&SignInEvent::Code { prompt: prompt(DEVICE_URL) });
    sign_in.update(&SignInEvent::Code { prompt: prompt("https://evil.invalid/") });
    refused(&sign_in).await;
}

#[tokio::test]
async fn a_failed_native_exit_is_not_success_and_keeps_the_original_status_without_returning_the_uri() {
    let error =
        scope_async("en", async { waiting(DEVICE_URL).open_with(|_| async { Ok(status(7)) }).await.unwrap_err() })
            .await;
    assert_eq!(error.code, ErrorCode::Internal);
    assert_eq!(error.message, "Could not open the browser (exit code 7).");
    assert!(!error.message.contains(DEVICE_URL));
    let json = serde_json::to_string(&error).unwrap();
    assert!(!json.contains("private-route-canary") && !json.contains("private-device-code"));
    for language in ["es", "fr", "de"] {
        culprit_model::i18n::scope(language, || {
            assert_eq!(
                error.message_source().render(),
                culprit_model::t!("ui.sign_in_dialog.browser_exit", code = culprit_model::format::digits("7".into()))
            );
            assert_ne!(error.message_source().render(), error.message);
        });
    }
}

#[cfg(unix)]
#[test]
fn a_launcher_terminated_by_signal_cannot_report_success_or_an_invented_exit_code() {
    use std::os::unix::process::ExitStatusExt;
    let error = culprit_model::i18n::scope("en", || opened(Ok(ExitStatus::from_raw(9))).unwrap_err());
    assert_eq!(error.code, ErrorCode::Internal);
    assert_eq!(error.message, "Could not open the browser because the opener stopped without an exit code.");
}

#[test]
fn nearby_desktop_errors_keep_existing_english_bytes_when_the_words_move_to_catalogs() {
    culprit_model::i18n::scope("en", || {
        for (message, expected) in [
            (message!("engine.brief.no_finding", id = "finding-7"), "No finding finding-7"),
            (message!("engine.no_saved_report", name = "sample"), "No saved report for 'sample'"),
            (message!("engine.scan_first", name = "sample"), "Run `culprit scan sample` first"),
            (message!("ui.ssh_fields.identity_unreadable"), "That identity file cannot be read from here"),
            (
                message!("ui.updates.check_failed", error = "native failure"),
                "Couldn't check for updates: native failure",
            ),
            (message!("ui.updates.endpoint_invalid"), "CULPRIT_UPDATE_ENDPOINT isn't a URL"),
            (message!("ui.updates.no_pending"), "No update is waiting. Check for updates again."),
            (
                message!("ui.updates.install_failed", error = "native failure"),
                "Couldn't install the update: native failure",
            ),
        ] {
            assert_eq!(message.render(), expected);
        }
    });
}

#[test]
fn browser_opener_resolution_and_path_forwarding_drop_relative_entries() {
    let relative = std::env::join_paths([PathBuf::from("."), PathBuf::from("relative-bin")]).unwrap();
    assert!(filter_absolute_path(Some(&relative)).is_none());

    let abs_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
    let mixed = std::env::join_paths([PathBuf::from("."), abs_dir.clone(), PathBuf::from("rel")]).unwrap();
    let filtered = filter_absolute_path(Some(&mixed)).unwrap();
    assert_eq!(std::env::split_paths(&filtered).collect::<Vec<_>>(), vec![abs_dir]);

    assert_eq!(resolve_executable(&["definitely-nonexistent-opener"], Some(&relative), &[]), None);
    if let Some(opener) = resolve_browser_opener(Some(&relative), |name| std::env::var_os(name)) {
        assert!(opener.is_absolute(), "resolved browser opener must be an absolute path: {opener:?}");
    }
}
