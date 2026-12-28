use super::*;
use crate::{
    ReferenceCoverage, TelemetryStream,
    captured_snapshot::{CapturedReadRef, CapturedStreamRows},
};

impl SavedQueryHistories<SavedSource, ()> for RiverFact {
    const QUERY_HISTORIES: &'static [SavedQueryHistoryDecl<Self, SavedSource, ()>] = &[
        SavedQueryHistoryDecl {
            kind: RiverReport::Flood,
            stream: TelemetryStream::QueryRuntime,
            place: ReportPlace::Database,
            archive: Archive::Masked("flood-history"),
            related: Some(WarehousePrimary::QueryRuntime),
            without_query_grant: WithoutQueryGrant::Masked,
            local_json: LocalQueryHistoryJson::ReportOnly,
            json: |made, _| Ok(json!(made.1)),
            explain: |_, companions| {
                let entries = companions.query_definitions.iter().map(|defs| defs.selected_rows.to_string()).collect();
                Ok((RiverReport::Flood, entries, vec![]))
            },
        },
        SavedQueryHistoryDecl {
            kind: RiverReport::Mouth,
            stream: TelemetryStream::QueryRuntime,
            place: ReportPlace::Database,
            archive: Archive::NoRoute,
            related: None,
            without_query_grant: WithoutQueryGrant::Refused,
            local_json: LocalQueryHistoryJson::ReportOnly,
            json: |made, _| Ok(json!(made.1)),
            explain: |_, _| Ok((RiverReport::Mouth, vec![], vec![])),
        },
    ];
}

fn history(kind: RiverReport) -> SavedQueryHistoryReport<SavedSource, (), RiverReport, Made, HostFact, HostDataset> {
    bind_saved_query_histories::<RiverFact, _, _, _, _, _, _>(Place {
        engine: RIVER,
        fact: river,
        kind: |kind| kind,
        report: |made| made,
        own_report: |made| Some(made),
    })
    .find(|report| report.kind == kind)
    .unwrap()
}

#[test]
fn a_query_report_checks_the_engine_place_and_stream_independently() {
    use TelemetryStream::{QueryRuntime, QueryWaits};
    let report = history(RiverReport::Flood);
    report.accepts_stream(&database(), QueryRuntime).unwrap();
    for (target, stream) in [
        (database_of(WELL), QueryRuntime),
        (shared(SharedResourceKind::Instance), QueryRuntime),
        (database(), QueryWaits),
    ] {
        assert_refused(report.accepts_stream(&target, stream), DeliveryProblem::UnsupportedSchema);
    }
}

#[test]
fn only_a_query_report_that_names_definitions_can_receive_them() {
    let capture = Capture::flood();
    let read = |stream| CapturedReadRef {
        capture: capture.reference.capture.clone(),
        manifest_sha256: "a".repeat(64).into(),
        source_sha256: "b".repeat(64).into(),
        streams: vec![CapturedStreamRows { stream, rows: 0 }],
    };
    let mut runtime = SavedQueryHistory {
        source: &capture.source,
        read: &read(TelemetryStream::QueryRuntime),
        reference_coverage: &ReferenceCoverage::default(),
        rows: SavedQueryHistoryRows::Runtime(&[]),
        selected_rows: 0,
        read_complete: true,
        collected_from: None,
        collected_until: None,
        wait_capture: None,
    };
    let definitions = QueryDefinitionEvidence {
        source: &capture.source,
        read: &read(TelemetryStream::QueryDefinitions),
        rows: &[],
        selected_rows: 0,
        read_complete: true,
    };
    let with_definitions = SavedCompanions { query_definitions: Some(definitions), ..SavedCompanions::none() };
    let detailed = history(RiverReport::Flood);
    let plain = history(RiverReport::Mouth);
    assert_eq!(plain.explain(&runtime).unwrap().0, RiverReport::Mouth);
    assert_refused(plain.explain_with(&runtime, &with_definitions), DeliveryProblem::UnsupportedSchema);
    assert_eq!(detailed.explain_with(&runtime, &with_definitions).unwrap().1, ["0"]);
    assert!(detailed.explain(&runtime).unwrap().1.is_empty());
    let baseline = SavedCompanions {
        baseline: Some(SavedBaseline::deferred(|| panic!("an unrelated baseline must not be opened"))),
        ..SavedCompanions::none()
    };
    assert_refused(detailed.explain_with(&runtime, &baseline), DeliveryProblem::UnsupportedSchema);
    runtime.rows = SavedQueryHistoryRows::Waits(&[]);
    assert_refused(detailed.explain(&runtime), DeliveryProblem::UnsupportedSchema);
}
