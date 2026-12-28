use super::*;
use crate::capture_fixtures::queries::query_wait_fragment_evidence;
use culprit_core::telemetry::*;
use culprit_model::{CaptureIdentity, CaptureRevision, disclosure::SqlDisclosure, plan::digest};
use culprit_mssql::{
    own_reports::query_wait_fragments::{CapturedQueryWaitFragmentReport as QueryWaitFragmentReport, try_shown},
    presentation::query_wait_fragments,
    query_store::{fragments::FragmentRead, wait_fragments},
};
use culprit_protocol::captured_snapshot::{CapturedReadRef, CapturedStreamRows};
use culprit_protocol::{ReferenceCoverage, TelemetryStream};
fn report() -> QueryWaitFragmentReport {
    let (source, records) = query_wait_fragment_evidence();
    let capture = CaptureIdentity {
        observation_id: "original-waits".into(),
        revision: Some(CaptureRevision {
            outbox_id: "original-wait-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let read = CapturedReadRef::new(
        &source,
        capture.clone(),
        digest(b"original-manifest"),
        vec![CapturedStreamRows { stream: TelemetryStream::QueryWaits, rows: 2 }],
    )
    .unwrap();
    let exports = records
        .into_iter()
        .filter(|row| matches!(row, TelemetryRecord::QueryWaits(_)))
        .enumerate()
        .map(|(ordinal, record)| (ExportedRecord::new(&source, &capture, record).unwrap(), ordinal as u32))
        .collect::<Vec<_>>();
    let original = CapturedQueryHistoryRead::from_exports(
        source,
        read,
        ReferenceCoverage::default(),
        ("2020-01-02T00:00:00Z".into(), "2020-01-02T00:00:01Z".into()),
        exports.into_iter().map(Ok),
        true,
    )
    .unwrap();
    let scope = original.description.query_history().cloned();
    let wait_capture = scope.as_ref().and_then(|s| s.waits.as_ref()).map(|w| (w.capture, w.coverage));
    let fragment = FragmentRead {
        source: original.description.source.clone(),
        selected_rows: 2,
        read_complete: original.read_complete,
        references_complete: original.reference_coverage.complete,
        read: Box::new(original.read.clone()),
        history_interval: scope.map(|s| s.interval),
        collected_from: Some(original.collected_from.clone()),
        collected_until: Some(original.collected_until.clone()),
    };
    wait_fragments::render(
        fragment,
        original.rows.iter().map(|row| Ok((&row.reference, row.fragment.wait().expect("wait fragment")))),
        wait_capture,
    )
    .unwrap()
}
#[test]
fn human_wait_output_keeps_each_native_fragment_and_every_scope_distribution_and_history_qualification() {
    let report = report();
    let text = query_wait_fragments(&report);
    assert!(text.contains(report.title.as_str()));
    assert!(text.contains(&report.summary));
    for entry in &report.entries {
        for metric in &entry.metrics {
            assert!(text.contains(metric.text.as_deref().unwrap()));
        }
    }
    for limitation in &report.limitations {
        assert!(text.contains(limitation));
    }
    let owner = culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let compact = try_shown(&report, SqlDisclosure::redacted(owner)).unwrap();
    assert_eq!(compact["entries_presented"], 2);
    assert_eq!(compact["historical_context"], true);
    assert_eq!(compact["references_complete"], report.references_complete.unwrap());
    crate::presentation::native::assert_no_json_keys(
        &compact,
        &["manifest_sha256", "source_sha256", "payload_sha256", "references", "qualifiers"],
    );
}
#[test]
fn native_labels_are_bounded_and_escaped() {
    let mut report = report();
    report.entries[0].category_description = Some("native\nlabel\u{1b}[31m😀".repeat(70));
    let text = query_wait_fragments(&report);
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains("native\nlabel"));
    assert!(text.contains(&statement::preview(report.entries[0].category_description.as_deref().unwrap())));
}
