//! What is too big to be saved with a finding costs neither the finding nor anything beside it.
use super::*;
use culprit_core::{DerivedFinding, telemetry::TelemetryRecord};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_protocol::derived_diagnosis::{MAX_DERIVED_REFERENCES, MAX_DERIVED_SQL_BYTES};

/// Analyze the recorded query with so many equal parts of its hour, and with another text.
async fn synthesized(parts: usize, text: Option<String>) -> Vec<DerivedFinding> {
    analyzed(crate::capture_fixtures::queries::query_evidence(), parts, text).await
}

async fn analyzed(
    (source, mut rows): (CollectionDescription, Vec<TelemetryRecord>),
    parts: usize,
    text: Option<String>,
) -> Vec<DerivedFinding> {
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
    if let Some(text) = text {
        let Some(TelemetryRecord::QueryDefinition(query)) = rows.first_mut() else { panic!("the query's definition") };
        query.source_text_bytes = Some(text.len().to_string());
        query.sql = DefinitionPayload::from_redacted_text(text);
    }
    let warehouse = Warehouse::open(ReadOnlyFixture::capture(source, rows).await, false).await;
    let every_text = RecoveryPayloadBudget { max_objects: 16, max_bytes: 4 << 20 };
    let capture = warehouse.read_with_native_payloads(QUERY_FAMILIES, every_text).await.unwrap();
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    let output = policy(false).synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    let again = policy(false).synthesize_captures(&capture, &[], RECORDED_AT, &display()).unwrap();
    assert_eq!(serde_json::to_value(&output).unwrap(), serde_json::to_value(&again).unwrap());
    output.findings
}

/// Query Store numbers a statement again after it was cleared. That doesn't make it another trouble.
#[tokio::test]
async fn a_statement_with_another_query_id_is_still_the_same_trouble() {
    let heavy = async |query_id: &str| {
        let findings = analyzed(crate::capture_fixtures::queries::query_store_evidence(query_id), 3, None).await;
        findings.into_iter().find(|row| row.finding.check == "heavy-query").expect("the query's finding")
    };
    let (before, after) = (heavy("17").await, heavy("4711").await);
    assert_ne!(before.finding.id, after.finding.id);
    assert_eq!(before.identity, after.identity);
}

#[tokio::test]
async fn a_finding_that_rests_on_300_rows_costs_no_other_finding_of_its_hour() {
    let links = |findings: &[DerivedFinding]| {
        let of_checks = findings.iter().map(|row| {
            (row.finding.id.to_string(), row.inputs.len(), row.unlinked_inputs.map_or(0, std::num::NonZeroU32::get))
        });
        of_checks.collect::<Vec<_>>()
    };
    let complete = links(&synthesized(3, None).await);
    let bounded = links(&synthesized(MAX_DERIVED_REFERENCES + 44, None).await);
    let [heavy, controlled] = ["heavy-query:", "controlled-capture:"];
    for (rows, linked, missing) in [(&complete, 3, 0), (&bounded, MAX_DERIVED_REFERENCES, 44)] {
        assert!(rows.iter().any(|(id, ..)| id.starts_with(controlled)), "{rows:?}");
        let (_, links, unlinked) = rows.iter().find(|(id, ..)| id.starts_with(heavy)).expect("the query's finding");
        assert_eq!((*links, *unlinked), (linked, missing));
    }
    let ids = |rows: &[(String, usize, u32)]| rows.iter().map(|(id, ..)| id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&complete), ids(&bounded));
}

#[tokio::test]
async fn a_finding_about_a_very_long_statement_says_where_its_text_is_and_costs_no_other_finding() {
    let statement = |bytes: usize, column: &str| {
        let [start, end] = ["SELECT ", " FROM orders"];
        let room = bytes - start.len() - end.len();
        let columns = column.repeat((room - 1) / column.len());
        let text = format!("{start}{columns}{}{end}", "x".repeat(room - columns.len()));
        assert_eq!(text.len(), bytes);
        text
    };
    let ids = |rows: &[DerivedFinding]| rows.iter().map(|row| row.finding.id.to_string()).collect::<Vec<_>>();
    let known = ids(&synthesized(3, None).await);
    for (bytes, column) in [
        (MAX_DERIVED_SQL_BYTES, "orders.note, "),
        (MAX_DERIVED_SQL_BYTES + 1, "orders.note, "),
        (MAX_DERIVED_SQL_BYTES, "orders.größe, "),
        (MAX_DERIVED_SQL_BYTES + 2, "orders.größe, "),
    ] {
        let text = statement(bytes, column);
        let findings = synthesized(3, Some(text.clone())).await;
        assert_eq!(ids(&findings), known, "{bytes} {column}");
        let finding = findings.iter().find(|row| row.finding.check == "heavy-query").unwrap();
        assert_eq!(finding.inputs.len(), 3);
        let [participant] = finding.case.participants.entries.as_slice() else { panic!("one statement") };
        assert!(participant.receipts().any(|row| row.stream == TelemetryStream::QueryDefinitions));
        assert_eq!(
            participant.statements[0].statement().sql,
            if bytes > MAX_DERIVED_SQL_BYTES {
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::KeptInOriginal }
            } else {
                DefinitionPayload::from_redacted_text(text)
            }
        );
    }
}
