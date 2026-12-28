//! Both native streams use the same five-row preview. A short list is independent of receipt coverage.
use super::super::{query_wait_fragments, runtime_fragments};
use crate::query_store::{
    fragment::QueryStoreFragment,
    fragments::FragmentRead,
    reads::fixture::{
        history::{identified_runtime, identified_wait},
        record,
    },
    runtime_fragments as runtime, wait_fragments as waits,
};
use crate::test_support::saved::capture;
use culprit_model::{plan::digest, runtime_measurement::StatementReferences};
use culprit_protocol::{
    TelemetryStream,
    captured_snapshot::{CapturedPosition, CapturedReadRef, CapturedRecordReference, CapturedStreamRows},
};

fn read(stream: TelemetryStream, count: u32) -> FragmentRead<CapturedReadRef> {
    let owner = capture("query-store");
    let read = CapturedReadRef {
        capture: owner.capture,
        manifest_sha256: owner.manifest_sha256,
        source_sha256: digest(b"query-store").into(),
        streams: vec![CapturedStreamRows { stream, rows: count }],
    };
    FragmentRead {
        source: "query-store".into(),
        selected_rows: count,
        read_complete: true,
        references_complete: true,
        read: Box::new(read),
        history_interval: None,
        collected_from: None,
        collected_until: None,
    }
}

fn position(stream: TelemetryStream, row_ordinal: u32) -> CapturedRecordReference {
    let payload_sha256 = digest(&row_ordinal.to_le_bytes()).into();
    CapturedRecordReference::Informational { position: CapturedPosition { stream, row_ordinal, payload_sha256 } }
}

#[test]
fn the_two_query_store_previews_report_limits_without_losing_positions() {
    use TelemetryStream::{QueryRuntime, QueryWaits};
    let query = StatementReferences::default();
    let mut executions = Vec::new();
    let mut delays = Vec::new();
    for index in 0..6 {
        let group = i64::from(index) + 1;
        let QueryStoreFragment::QueryRuntime(row) =
            record(&identified_runtime(group, 1_000), QueryRuntime, query.clone()).unwrap()
        else {
            panic!()
        };
        executions.push((position(QueryRuntime, index), row));
        let QueryStoreFragment::QueryWaits(wait) =
            record(&identified_wait(group, 40), QueryWaits, query.clone()).unwrap()
        else {
            panic!()
        };
        delays.push((position(QueryWaits, index), wait));
    }
    for count in [5, 6] {
        let mut work = runtime::render(
            read(QueryRuntime, count),
            executions.iter().take(count as usize).map(|(key, row)| Ok((key, row))),
        )
        .unwrap();
        let mut waited = waits::render(
            read(QueryWaits, count),
            delays.iter().take(count as usize).map(|(key, row)| Ok((key, row))),
            None,
        )
        .unwrap();
        for truncated in [false, true] {
            work.presentation_limited = truncated;
            waited.presentation_limited = truncated;
            for summary in
                [runtime_fragments::public_json(&work).unwrap(), query_wait_fragments::public_json(&waited).unwrap()]
            {
                assert_eq!(summary["observed_rows"], count);
                assert_eq!(summary["entries_presented"], 5);
                assert_eq!(summary["entries_limited"], truncated || count == 6);
                assert_eq!(summary["read_complete"], true);
                assert_ne!(summary["entries"][0]["reference"], summary["entries"][1]["reference"]);
            }
        }
    }
}
