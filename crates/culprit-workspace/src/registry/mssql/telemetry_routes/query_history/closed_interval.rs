//! An interval that has just closed. Query Store still has several rows for one plan, and a later read finds them
//! combined. The numbers of the rows come from a SQL Server 2022 with intervals of one minute.
use super::boxed::complete_replies;
use super::*;
use culprit_admission::SourceGate;
use culprit_model::{Result, error::ErrorDiagnostic};
use culprit_mssql::query_store::waits::semantics as wait_semantics;
use culprit_native_collector::collector::capture::{CaptureAdmission, SourceFactory, collect_diagnosed};
use culprit_protocol::{CollectionStatus, CollectionStop, wait_semantics::WaitCaptureState};
use std::{collections::BTreeMap, sync::Mutex};
use tokio_util::sync::CancellationToken;

struct OneSource(Mutex<Option<Box<TelemetrySource>>>);

#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for OneSource {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        crate::capture_fixture_roster()
    }

    async fn open(&self, _: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        Ok(self.0.lock().unwrap().take().expect("one capture opens its source once"))
    }
}

struct Export {
    manifest: CollectionManifest,
    diagnostic: Option<Box<ErrorDiagnostic>>,
    records: Vec<ExportedRecord>,
}

/// The files that the collector writes and sends, as they are after the capture.
async fn export(runtime: Vec<NativeRow>, waits: Vec<NativeRow>) -> Export {
    export_replies(complete_replies(3, false, runtime, waits)).await
}

async fn export_replies(replies: Replies) -> Export {
    let (source, _) = source(replies, &request(), None);
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("capture");
    let capture = culprit_admission::observation_identity().unwrap();
    let artifact = collect_diagnosed(
        &SourceGate::default(),
        &OneSource(Mutex::new(Some(source))),
        request(),
        &output,
        capture,
        &CancellationToken::new(),
        None,
    )
    .await
    .unwrap();
    let records = artifact
        .manifest
        .files
        .iter()
        .flat_map(|file| {
            let text = std::fs::read_to_string(output.join(&file.file)).unwrap();
            text.lines().map(|line| serde_json::from_str(line).unwrap()).collect::<Vec<ExportedRecord>>()
        })
        .collect();
    Export { manifest: artifact.manifest, diagnostic: artifact.diagnostic, records }
}

pub(super) fn runtime(executions: i64, rows: (f64, i64, i64, i64, f64), last: &str) -> NativeRow {
    let (average, last_rows, minimum, maximum, deviation) = rows;
    replace(
        &identified_runtime(1, 1_000),
        &[
            ("replica_group_id", Val::Null),
            ("execution_type", Val::Int(0)),
            ("count_executions", Val::Int(executions)),
            ("avg_rowcount", Val::Float(average)),
            ("last_rowcount", Val::Int(last_rows)),
            ("min_rowcount", Val::Int(minimum)),
            ("max_rowcount", Val::Int(maximum)),
            ("stdev_rowcount", Val::Float(deviation)),
            ("last_execution_at", Val::Text(last.into())),
        ],
    )
}

pub(super) fn wait(total: i64, average: f64, deviation: f64) -> NativeRow {
    replace(
        &identified_wait(1, total),
        &[
            ("replica_group_id", Val::Null),
            ("execution_type", Val::Int(0)),
            ("avg_query_wait_time_ms", Val::Float(average)),
            ("last_query_wait_time_ms", Val::Int(0)),
            ("min_query_wait_time_ms", Val::Int(0)),
            ("stdev_query_wait_time_ms", Val::Float(deviation)),
        ],
    )
}

/// What a warehouse has of the interval after these exports: of each record the latest one.
fn warehouse<'a>(exports: impl IntoIterator<Item = &'a Export>) -> (u64, u64) {
    let latest: BTreeMap<_, _> = exports
        .into_iter()
        .flat_map(|export| &export.records)
        .filter(|row| matches!(row.record, TelemetryRecord::QueryRuntime(_) | TelemetryRecord::QueryWaits(_)))
        .map(|row| (row.record_id.as_deref().expect("a resolved record"), &row.record))
        .collect();
    latest.into_values().fold((0, 0), |(executions, waited), record| match record {
        TelemetryRecord::QueryRuntime(row) => (executions + row.executions.get(), waited),
        TelemetryRecord::QueryWaits(row) => (executions, waited + row.total.integer().unwrap()),
        _ => unreachable!(),
    })
}

#[tokio::test]
async fn an_interval_that_is_still_in_parts_is_exported_at_the_first_try_and_replaced_by_the_next_read() {
    let first = export(
        vec![
            runtime(2, (1.0, 1, 1, 1, 0.0), "2020-01-01T06:29:16.7100000Z"),
            runtime(2, (6.0, 9, 1, 9, 3.0), "2020-01-01T06:29:17.0400000Z"),
            runtime(1, (6.0, 6, 6, 6, 0.0), "2020-01-01T06:29:18.0630000Z"),
        ],
        vec![
            wait(2_248, 749.333_333_333_333_4, 1_060.036_956_902_918_5),
            wait(2_854, 1_427.0, 1_427.594_939_049_589_1),
        ],
    )
    .await;
    assert_eq!(first.manifest.status, CollectionStatus::Complete, "{:?}", first.diagnostic);
    assert_eq!(warehouse([&first]), (5, 5_102));

    let second = export(
        vec![runtime(5, (4.0, 6, 1, 9, 3.098_386_676_965_933_4), "2020-01-01T06:29:18.0630000Z")],
        vec![wait(5_102, 1_020.4, 1_264.766_239_271_115_2)],
    )
    .await;
    assert_eq!(second.manifest.status, CollectionStatus::Complete, "{:?}", second.diagnostic);
    assert_eq!(warehouse([&first, &second]), (5, 5_102), "the later read replaces the earlier one");
}

#[tokio::test]
async fn waits_that_cannot_be_added_up_leave_a_complete_capture_that_names_the_gap() {
    let rows = vec![runtime(5, (4.0, 6, 1, 9, 3.0), "2020-01-01T06:29:18.0630000Z")];
    let too_much = (0..3).map(|_| wait(i64::MAX, 1.0, 0.0)).collect();
    let export = export(rows, too_much).await;
    assert_eq!(export.manifest.status, CollectionStatus::Complete, "{:?}", export.diagnostic);
    assert_eq!(warehouse([&export]), (5, 0));
    let history = export.manifest.description.as_ref().unwrap().query_history().unwrap();
    assert_eq!(history.waits, Some(wait_semantics(WaitCaptureState::Unavailable)));
    assert_eq!(history.native_properties["waits_view_available"], "true");
}

#[tokio::test]
async fn a_read_that_ends_early_says_why_and_not_that_a_page_is_invalid() {
    let rows = || vec![runtime(5, (4.0, 6, 1, 9, 3.0), "2020-01-01T06:29:18.0630000Z")];
    let replies = || complete_replies(3, false, rows(), vec![wait(10, 2.0, 0.0)]);
    let read = |column: &str| {
        let has_column = |row: &NativeRow| row.columns().any(|(name, _)| name == column);
        replies().iter().position(|reply| reply.as_ref().is_ok_and(|rows| rows.iter().any(has_column))).unwrap()
    };
    // Each page asks for the load of the server first.
    for page in [read("count_executions"), read("total_query_wait_time_ms")] {
        for (read, stop) in [(page - 1, CollectionStop::Pressure), (page, CollectionStop::TimedOut)] {
            let mut replies = replies();
            replies.truncate(read);
            replies.push(Err(ScriptError::Stopped(stop)));
            let export = export_replies(replies).await;
            assert_eq!(export.manifest.status, CollectionStatus::Incomplete(stop));
            let unread = export.manifest.files.iter().filter(|file| file.status != CollectionStatus::Complete);
            assert!(unread.clone().count() > 1 && unread.into_iter().all(|file| file.status == export.manifest.status));
            assert!(export.diagnostic.is_some());
        }
    }
}
