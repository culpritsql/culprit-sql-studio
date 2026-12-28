use super::*;
use culprit_model::error_detail::CollectionStop;
use std::{sync::Arc, time::Duration};
use tokio::sync::{Semaphore, oneshot};

#[tokio::test]
async fn cancellation_waits_for_the_same_admitted_cpu_owner_before_reusing_its_permit() {
    let gate = Arc::new(Semaphore::new(1));
    let permit = gate.clone().acquire_owned().await.unwrap();
    let cancellation = CancellationToken::new();
    let token = cancellation.clone();
    let (started, ready) = oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let task = tokio::spawn(async move {
        requests::settle_import(
            &culprit_workspace::BlockingPool::default(),
            Some(permit),
            &token,
            LOG_IMPORT_TIMEOUT,
            move |operation| {
                started.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(2)).unwrap();
                culprit_workspace::native_logs::analyze_bytes_with(
                    b"<events/>",
                    NativeLogFormat::named("mssql-extended-events-xml").unwrap(),
                    Default::default(),
                    operation,
                )
            },
        )
        .await
    });
    ready.await.unwrap();
    cancellation.cancel();
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    assert_eq!(gate.available_permits(), 0);
    release.send(()).unwrap();
    assert!(task.await.unwrap().is_err());
    assert_eq!(gate.available_permits(), 1);
}

#[tokio::test]
async fn caller_drop_cannot_release_a_slot_while_the_actual_blocking_worker_is_still_active() {
    let gate = Arc::new(Semaphore::new(1));
    let permit = gate.clone().acquire_owned().await.unwrap();
    let (started, ready) = oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let task = tokio::spawn(async move {
        requests::settle_import(
            &culprit_workspace::BlockingPool::default(),
            Some(permit),
            &CancellationToken::new(),
            LOG_IMPORT_TIMEOUT,
            move |operation| {
                started.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(2)).unwrap();
                culprit_workspace::native_logs::analyze_bytes_with(
                    b"<events/>",
                    NativeLogFormat::named("mssql-extended-events-xml").unwrap(),
                    Default::default(),
                    operation,
                )
            },
        )
        .await
    });
    ready.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(gate.available_permits(), 0);
    release.send(()).unwrap();
    let held = tokio::time::timeout(Duration::from_secs(2), gate.acquire()).await.unwrap().unwrap();
    drop(held);
}

#[tokio::test]
async fn selected_path_uses_the_canonical_engine_reader_and_bounds_without_returning_the_path() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "culprit-event-xml-{}-{}.xml",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let xml = b"<event name=\"attention\" package=\"sqlserver\" timestamp=\"2020-01-01T12:00:00Z\"/>";
    std::fs::write(&path, xml).unwrap();
    let selected = path.clone();
    let result = requests::settle_import(
        &culprit_workspace::BlockingPool::default(),
        None,
        &CancellationToken::new(),
        LOG_IMPORT_TIMEOUT,
        move |operation| {
            culprit_workspace::native_logs::analyze_file_with(
                &selected,
                NativeLogFormat::named("mssql-extended-events-xml").unwrap(),
                Default::default(),
                operation,
            )
        },
    )
    .await;
    std::fs::remove_file(&path).unwrap();
    let result = result.unwrap();
    let expected = culprit_workspace::native_logs::analyze_bytes(
        xml,
        NativeLogFormat::named("mssql-extended-events-xml").unwrap(),
        Default::default(),
    )
    .unwrap();
    assert_eq!(result.input, expected.input);
    assert_eq!(result.report, expected.report);
    assert_eq!(result.native_events, expected.native_events);
    assert!(matches!(result.evidence, culprit_core::EngineFact::Mssql(_)), "expected mssql extended events");
    let evidence = serde_json::to_value(&result.evidence).unwrap();
    assert_eq!(evidence["fact"]["kind"], "extended-events");
    assert!(evidence["fact"]["data"]["resource"].is_null());
    assert!(!serde_json::to_string(&result).unwrap().contains(&path.display().to_string()));
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let result = requests::settle_import(
        &culprit_workspace::BlockingPool::default(),
        None,
        &cancellation,
        LOG_IMPORT_TIMEOUT,
        move |operation| {
            culprit_workspace::native_logs::analyze_file_with(
                &path,
                NativeLogFormat::named("mssql-extended-events-xml").unwrap(),
                Default::default(),
                operation,
            )
        },
    )
    .await
    .unwrap_err();
    assert_eq!(result.detail, Some(culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));
}

#[tokio::test]
async fn selected_xel_path_dispatches_binary_decoder_without_cross_fallback_or_returning_the_path() {
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    assert_eq!(format_for_path(Path::new("/tmp/capture.XEL")).unwrap().name(), "mssql-extended-events-xel");
    assert_eq!(format_for_path(Path::new("/tmp/capture.xml")).unwrap().name(), "mssql-extended-events-xml");
    assert!(format_for_path(Path::new("/tmp/capture.sqlplan")).is_err());

    const SAMPLE_XEL: &[u8] =
        include_bytes!("../../../../../crates/engines/mssql/portable/src/plan/test_support/mssql-events.sample.xel");
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "culprit-event-xel-{}-{}.xel",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, SAMPLE_XEL).unwrap();
    let format = format_for_path(&path).unwrap();
    let selected = path.clone();
    let result = requests::settle_import(
        &culprit_workspace::BlockingPool::default(),
        None,
        &CancellationToken::new(),
        LOG_IMPORT_TIMEOUT,
        move |operation| {
            culprit_workspace::native_logs::analyze_file_with(&selected, format, Default::default(), operation)
        },
    )
    .await;
    std::fs::remove_file(&path).unwrap();
    let result = result.unwrap();
    assert_eq!(result.input.format, NativeLogFormat::named("mssql-extended-events-xel").unwrap());
    assert!(matches!(result.evidence, culprit_core::EngineFact::Mssql(_)), "expected mssql extended events");
    let evidence = serde_json::to_value(&result.evidence).unwrap();
    assert_eq!(evidence["fact"]["kind"], "extended-events");
    assert!(evidence["fact"]["data"]["resource"].is_null());
    assert_eq!(evidence["fact"]["data"]["observations"].as_array().unwrap().len(), 4);
    assert!(!serde_json::to_string(&result).unwrap().contains(&path.display().to_string()));
}
