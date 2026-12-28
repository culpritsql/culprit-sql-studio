use crate::capture_fixtures::queries::query_runtime_fragment_evidence;
use culprit_core::telemetry::*;
use culprit_model::{CaptureIdentity, CaptureRevision, disclosure::SqlDisclosure, plan::digest, t};
use culprit_mssql::{
    own_reports::runtime_fragments::{CapturedQueryRuntimeFragmentReport as QueryRuntimeFragmentReport, try_shown},
    presentation::runtime_fragments,
    query_store::{fragments::FragmentRead, runtime_fragments as owner_runtime_fragments},
};
use culprit_protocol::captured_snapshot::{CapturedReadRef, CapturedStreamRows};
use culprit_protocol::{ReferenceCoverage, TelemetryStream};
fn report() -> QueryRuntimeFragmentReport {
    let (source, records) = query_runtime_fragment_evidence(true);
    let capture = CaptureIdentity {
        observation_id: "original".into(),
        revision: Some(CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "1".into() }),
    };
    let read = CapturedReadRef::new(
        &source,
        capture.clone(),
        digest(b"manifest"),
        vec![CapturedStreamRows { stream: TelemetryStream::QueryRuntime, rows: 2 }],
    )
    .unwrap();
    let rows = records
        .into_iter()
        .filter(|row| matches!(row, TelemetryRecord::QueryRuntime(_)))
        .enumerate()
        .map(|(ordinal, row)| (ExportedRecord::new(&source, &capture, row).unwrap(), ordinal as u32))
        .collect::<Vec<_>>();
    let read = CapturedQueryHistoryRead::from_exports(
        source,
        read,
        ReferenceCoverage::default(),
        ("2020-01-02T00:00:00Z".into(), "2020-01-02T00:00:01Z".into()),
        rows.into_iter().map(Ok),
        true,
    )
    .unwrap();
    let fragment = FragmentRead {
        source: read.description.source.clone(),
        selected_rows: 2,
        read_complete: read.read_complete,
        references_complete: read.reference_coverage.complete,
        read: Box::new(read.read.clone()),
        history_interval: read.description.query_history().map(|s| s.interval.clone()),
        collected_from: Some(read.collected_from.clone()),
        collected_until: Some(read.collected_until.clone()),
    };
    owner_runtime_fragments::render(
        fragment,
        read.rows.iter().map(|row| Ok((&row.reference, row.fragment.runtime().expect("runtime fragment")))),
    )
    .unwrap()
}
#[test]
fn human_runtime_output_preserves_exact_endpoints_unknown_mean_all_present_metrics_and_native_qualifications() {
    let report = report();
    let text = runtime_fragments(&report);
    assert!(text.contains(report.title.as_str()));
    assert!(text.contains(&report.summary));
    for entry in &report.entries {
        for metric in &entry.metrics {
            for statistic in &metric.statistics {
                assert!(text.contains(statistic.text.as_deref().unwrap()));
            }
        }
    }
    for limitation in &report.limitations {
        assert!(text.contains(limitation));
    }
    assert!(text.contains("9007199254740993"));
    assert!(text.contains(&t!("view.runtime_fragments.unknown")));
    let owner = culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let compact = try_shown(&report, SqlDisclosure::redacted(owner)).unwrap();
    assert_eq!(compact["entries_presented"], 2);
    assert_eq!(compact["entries"][0]["executions"], "2");
    crate::presentation::native::assert_no_json_keys(
        &compact,
        &["manifest_sha256", "source_sha256", "qualifiers", "payload_sha256"],
    );
}
