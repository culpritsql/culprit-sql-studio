//! Actual CLI intake -> sealed local original -> normal scan -> source-free saved replay for both families.

use super::*;
use culprit_model::{error::Result, error_detail::CollectionStop};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_workspace::fixture_admission::cases::CdcCase;
use culprit_workspace::fixture_admission::cases::ChangeFeedCase;
use culprit_workspace::fixture_admission::recorded::cdc_evidence;
use culprit_workspace::fixture_admission::recorded::change_feed_evidence;
#[test]
fn each_native_history_requires_one_explicit_original_and_an_outbox_without_enabling_acquisition() {
    for flag in ["--cdc-capture", "--change-feed-capture"] {
        assert!(args(&[flag, "original"]).is_err());
        let parsed = args(&["--evidence-outbox", "outbox", flag, "original"]).unwrap();
        assert!(!parsed.snapshot_options().collect_shared_resources);
        let kind = parsed.captured.original().unwrap().unwrap().attachment;
        assert_eq!(
            kind.analysis(),
            if flag == "--cdc-capture" { ScanAttachment::CHANGE_DATA_CAPTURE } else { ScanAttachment::CHANGE_FEED }
                .analysis()
        );
    }
    assert!(args(&["--evidence-outbox", "outbox", "--cdc-capture", "one", "--change-feed-capture", "two"]).is_err());
}
#[tokio::test]
async fn both_cli_histories_retain_original_scope_sources_and_clocks_through_offline_replay() {
    for (flag, (source, rows)) in [
        ("--cdc-capture", cdc_evidence(CdcCase::PartialErrors)),
        ("--change-feed-capture", change_feed_evidence(ChangeFeedCase::NativeNulls)),
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let (_home, workspace) = workspace(calls.clone(), None);
        let mut fixture = snapshot_on(&workspace, source.clone(), rows).await;
        drop(fixture.outbox.take());
        let parsed = args(&[
            "--evidence-outbox",
            fixture.directory.to_str().unwrap(),
            flag,
            &fixture.manifest.capture.observation_id,
            "--plans",
            "0",
        ])
        .unwrap();
        let report = observed_scan(&workspace, &parsed).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let (originals, view) = if flag == "--cdc-capture" {
            (
                culprit_core::facts::mssql::change_capture_originals(&report.snapshot, MssqlChangeCaptureFamily::Cdc),
                serde_json::to_value(report.sections.cdc().unwrap()).unwrap(),
            )
        } else {
            (
                culprit_core::facts::mssql::change_capture_originals(
                    &report.snapshot,
                    MssqlChangeCaptureFamily::ChangeFeed,
                ),
                serde_json::to_value(report.sections.change_feed().unwrap()).unwrap(),
            )
        };
        let culprit_core::telemetry::RecordedOperationalRead::Captured { read } = &originals[0] else { panic!() };
        assert_eq!(read.description, source);
        assert_eq!(read.origin.capture.capture, fixture.manifest.capture);
        assert_eq!(view[0]["context"]["observed_from"], source.observation.snapshot().unwrap().observed_from);
        assert_eq!(view[0]["sources"].as_array().unwrap().len(), 3);
        let path =
            workspace.reports().directory("local-evidence").unwrap().join(format!("{}.json", report.snapshot.id));
        let offline = Workspace::open_in(
            fixture.directory.parent().unwrap().join("offline"),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .with_provider(
            culprit_portable_roster::engine_ids::MSSQL,
            ProviderRegistration::new(
                culprit_portable_roster::engine_ids::MSSQL,
                Arc::new(|_, _context| panic!("saved replay opens no native provider")),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                vec![],
            )
            .unwrap(),
        )
        .unwrap();
        let saved = offline.reports().analyze_file(&path).unwrap();
        let reopened = if flag == "--cdc-capture" {
            serde_json::to_value(saved.sections.cdc()).unwrap()
        } else {
            serde_json::to_value(saved.sections.change_feed()).unwrap()
        };
        assert_eq!(reopened, view);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let mut compact = serde_json::json!({});
        let policy = culprit_model::disclosure::SqlDisclosure::redacted(
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
        );
        culprit_workspace::presentation::waits::wire::write_prepared(&mut compact, &report.sections, policy);
        let key = if flag == "--cdc-capture" { "cdc" } else { "change_feed" };
        assert!(compact.get("cdc").is_none() && compact.get("change_feed").is_none());
        assert_eq!(
            compact["change_capture"][key][0]["original_read_bounds"]["from"],
            source.observation.snapshot().unwrap().observed_from
        );
        assert_eq!(compact["change_capture"][key][0]["sources"].as_array().unwrap().len(), 3);
        assert!(compact["change_capture"][key][0]["entries_presented"].as_u64().unwrap() <= 5);
    }
}

#[tokio::test]
async fn cancelled_history_intake_never_enters_the_normal_scan_factory() {
    for (kind, (source, rows)) in [
        (ScanAttachment::CHANGE_DATA_CAPTURE, cdc_evidence(CdcCase::ErrorAndProgress)),
        (ScanAttachment::CHANGE_FEED, change_feed_evidence(ChangeFeedCase::ProgressAndError)),
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let (_home, workspace) = workspace(calls.clone(), None);
        let fixture = snapshot_on(&workspace, source, rows).await;
        let reader = OutboxLocalCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let error = observed_captured_scan(
            &workspace,
            &args(&[]).unwrap(),
            &reader,
            CapturedOriginal { observation_id: &fixture.manifest.capture.observation_id, attachment: kind },
            &cancellation,
        )
        .await
        .unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(workspace.reports().history("local-evidence").unwrap().reports.is_empty());
    }
}

#[test]
fn captured_scan_concrete_controllers_and_completed_outputs_are_bounded_before_native_decoding() {
    const MAX_INLINE_BYTES: usize = 4096;
    fn storage<Args, F: Future>(_: impl FnOnce(Args) -> F) -> (usize, usize) {
        (std::mem::size_of::<F>(), std::mem::size_of::<F::Output>())
    }
    // Do not construct a client, read an Outbox or poll a future. These are the actual production bodies,
    // not only the erased wrapper's16 bytes, and include the completion shape carried by each controller.
    let bodies = [
        storage(
            |(workspace, source, args, observation): (
                &'static Workspace,
                &'static mut LocalSavedReport<'static>,
                &'static crate::ScanArgs,
                culprit_workspace::ProviderOperationObservation,
            )| scan_body(workspace, source, args, observation),
        ),
        storage(
            |(source, args, reader, original, cancel, observation): (
                &'static LocalSavedReport<'static>,
                &'static crate::ScanArgs,
                &'static dyn LocalCaptureIdReader,
                CapturedOriginal<'static>,
                &'static CancellationToken,
                culprit_workspace::ProviderOperationObservation,
            )| captured_scan_body(source, args, reader, original, cancel, observation),
        ),
        storage(|(cancel, work): (&'static CancellationToken, ScanTask<'static>)| {
            scan_until_cancelled(cancel, move || work)
        }),
        storage(|(cancel, work): (&'static CancellationToken, ScanTask<'static>)| {
            crate::collection_shutdown::run(cancel, work)
        }),
        storage(|(cancel, work): (&'static CancellationToken, ScanTask<'static>)| {
            crate::collection_shutdown::with_signal(cancel, work, std::future::pending::<Result<()>>())
        }),
    ];
    for (future, completed) in bodies {
        assert!(future <= MAX_INLINE_BYTES, "controller retains {future} inline bytes");
        assert!(completed <= MAX_INLINE_BYTES, "completed controller output transports {completed} inline bytes");
    }
    assert!(std::mem::size_of::<Result<Box<Report>>>() <= MAX_INLINE_BYTES);
}
