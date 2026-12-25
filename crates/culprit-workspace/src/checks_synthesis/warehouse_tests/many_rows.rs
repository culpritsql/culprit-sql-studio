//! A finding that rests on more rows than it can link stays, and so does everything beside it.
use super::*;
use culprit_core::{DerivedFinding, telemetry::TelemetryRecord};
use culprit_protocol::derived_diagnosis::MAX_DERIVED_REFERENCES;

/// Analyze the recorded query with so many equal parts of its hour.
async fn synthesized(parts: usize) -> Vec<DerivedFinding> {
    let (source, mut rows) = crate::capture_fixtures::queries::query_evidence();
    let runtime = rows.iter().find_map(|row| match row {
        TelemetryRecord::QueryRuntime(runtime) => Some(runtime.clone()),
        _ => None,
    });
    let mut runtime = runtime.expect("a recorded runtime");
    runtime.executions = culprit_model::Counter::new(2_000);
    let duration = &mut runtime.metrics[0];
    (duration.average, duration.minimum) = (Some(3_000_000.0), None);
    (duration.maximum, duration.standard_deviation) = (None, None);
    rows.retain(|row| row.stream() != TelemetryStream::QueryRuntime);
    for part in 0..parts {
        runtime.key.native.id = format!("native-runtime-{part}");
        rows.push(TelemetryRecord::QueryRuntime(runtime.clone()));
    }
    let warehouse = Warehouse::open(ReadOnlyFixture::capture(source, rows).await, false).await;
    let capture = warehouse.read(QUERY_FAMILIES).await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    let output = policy(false).synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    let again = policy(false).synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    assert_eq!(serde_json::to_value(&output).unwrap(), serde_json::to_value(&again).unwrap());
    output.findings
}

#[tokio::test]
async fn a_finding_that_rests_on_300_rows_costs_no_other_finding_of_its_hour() {
    let links = |findings: &[DerivedFinding]| {
        let of_checks = findings.iter().map(|row| {
            (row.finding.id.to_string(), row.inputs.len(), row.unlinked_inputs.map_or(0, std::num::NonZeroU32::get))
        });
        of_checks.collect::<Vec<_>>()
    };
    let complete = links(&synthesized(3).await);
    let bounded = links(&synthesized(MAX_DERIVED_REFERENCES + 44).await);
    let [heavy, controlled] = ["heavy-query:", "controlled-capture:"];
    for (rows, linked, missing) in [(&complete, 3, 0), (&bounded, MAX_DERIVED_REFERENCES, 44)] {
        assert!(rows.iter().any(|(id, ..)| id.starts_with(controlled)), "{rows:?}");
        let (_, links, unlinked) = rows.iter().find(|(id, ..)| id.starts_with(heavy)).expect("the query's finding");
        assert_eq!((*links, *unlinked), (linked, missing));
    }
    let ids = |rows: &[(String, usize, u32)]| rows.iter().map(|(id, ..)| id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&complete), ids(&bounded));
}
