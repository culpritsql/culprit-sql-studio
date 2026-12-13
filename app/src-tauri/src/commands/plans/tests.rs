use super::*;
use crate::commands::localization::{AppLanguage, set_language};
use culprit_model::error::ErrorCode;
use culprit_workspace::Workspace;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, mpsc};
use std::task::{Context, Waker};
use std::time::Duration;
use tauri::Manager;

#[path = "../../../../../tests/support/progress_reply.rs"]
mod progress_reply;

#[tokio::test]
async fn desktop_progress_checks_native_plan_ownership_before_publication() {
    use culprit_model::{EngineRefusal, error::Error};

    for (narrow, roster) in [
        (true, culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap()),
        (false, culprit_portable_roster::builtin_roster()),
    ] {
        let directory = std::env::temp_dir().join(format!("culprit-desktop-progress-{}-{narrow}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let roster = Arc::new(roster);
        for foreign_child in [false, true] {
            let app = tauri::test::mock_app();
            assert!(app.manage(AppLanguage::default()));
            let workspace = progress_reply::configure(Workspace::open_in(&directory, roster.clone()), foreign_child);
            assert!(app.manage(Arc::new(workspace)));
            let result = query_progress(
                app.state(),
                app.state(),
                progress_reply::CONNECTION.into(),
                progress_reply::SESSION.into(),
                true,
            )
            .await;
            if foreign_child {
                let wire = tauri::ipc::InvokeError::from(result.unwrap_err()).0;
                let expected = serde_json::to_value(Error::from(EngineRefusal::InvalidSource)).unwrap();
                assert_eq!(wire, expected);
            } else {
                assert!(result.unwrap().0["plan"]["view"].is_object());
            }
            drop(app);
            std::fs::remove_dir_all(&directory).unwrap();
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn queued_plan_commands_keep_their_language_boundaries() {
    let app = tauri::test::mock_app();
    assert!(app.manage(AppLanguage::default()));
    let lang = || app.state::<AppLanguage>();
    assert!(set_language(lang(), "en".into()));
    let dir = std::env::temp_dir().join(format!("culprit-plan-language-{}", std::process::id()));
    let workspace = Workspace::open_in(dir, Arc::new(culprit_portable_roster::builtin_roster()));
    assert!(app.manage(Arc::new(workspace)));
    let ws = || app.state::<Arc<Workspace>>();
    let mut plan = fixture_parse_plan(r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}]"#).unwrap();
    plan.edit_portable(|plan_fields| {
        plan_fields.raw = None;
        Ok(())
    })
    .unwrap();

    // Fill this workspace’s pool with real work and wait for both workers to confirm they own a permit.
    let mut blockers = Vec::new();
    for _ in 0..2 {
        let (release, wait) = mpsc::channel();
        let (started, ready) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(ws().blocking().run(move || {
            started.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(10)).unwrap();
            Ok(())
        }));
        tokio::time::timeout(Duration::from_secs(10), ready).await.unwrap().unwrap();
        blockers.push((release, worker));
    }

    let plan = returned_plan(&plan);
    let mut parse = pin!(parse_plan(ws(), lang(), String::new()));
    let mut export =
        pin!(export_plan(ws(), lang(), plan.clone(), "Orders".into(), ExportFormat::Native, ExportOptions::default()));
    let mut diff = pin!(diff_plans(ws(), lang(), plan.clone(), plan, "Before".into(), "After".into(), None));
    {
        let mut context = Context::from_waker(Waker::noop());
        assert!(parse.as_mut().poll(&mut context).is_pending());
        assert!(export.as_mut().poll(&mut context).is_pending());
        assert!(diff.as_mut().poll(&mut context).is_pending());
    }

    assert!(set_language(lang(), "de".into()));
    for (release, worker) in blockers {
        release.send(()).unwrap();
        worker.await.unwrap().unwrap();
    }
    let (parse, export, diff) = tokio::join!(parse, export, diff);
    let parse = parse.unwrap_err();
    let export = export.expect_err("native export should refuse a plan without original text");
    let diff = diff.unwrap();
    assert_eq!(
        (parse.code, parse.message.as_str(), export.code, export.message.as_str(), diff.headlines.as_slice()),
        (
            ErrorCode::InvalidInput,
            "Es gibt keinen Plan zum Lesen",
            ErrorCode::InvalidInput,
            "Dieser Plan hat keinen Originaltext zum Speichern",
            &["After runs the same steps as Before.".into()][..]
        ),
        "queued parse, standalone export, and diff"
    );
}
