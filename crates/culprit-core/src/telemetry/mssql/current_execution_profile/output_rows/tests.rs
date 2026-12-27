use crate::telemetry::MssqlCurrentExecutionProfilePoint;
use culprit_mssql::request_work::execution_profile::ExecutionInputRowsUnavailable;
use culprit_mssql::request_work::execution_profile::{
    CurrentExecutionProfileEvidence, ExecutionInputRows, ExecutionProfileNodeEvidence, MssqlExecutionOperators,
    MssqlExecutionProfiles, OutputRowsSoFar,
};
use culprit_protocol::SourcePartition;

fn native_point() -> MssqlCurrentExecutionProfilePoint {
    use crate::telemetry::*;
    use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
    use culprit_protocol::{ActivityPopulation, ActivitySnapshotDescription, DiagnosticEvidenceRef};
    use serde_json::Value;

    // Retain the recorded native counters. The test creates a fresh original from the
    // anonymized activity row, so the old export's receipt never becomes current evidence.
    let mut point: Value = serde_json::from_str(include_str!("native_lightweight_point.json")).unwrap();
    let focus = &mut point["focus"];
    let at = focus["original_observed_at"].as_str().unwrap();
    let source_name = focus["source"].as_str().unwrap();
    let source = CollectionDescription {
        target: serde_json::from_value(focus["target"].clone()).unwrap(),
        partition: serde_json::from_value(focus["partition"].clone()).unwrap(),
        source: source_name.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            at: at.into(),
            observed_from: at.into(),
            observed_until: at.into(),
            epoch: Some(focus["epoch"].as_str().unwrap().into()),
            database_writable: focus["database_writable"].as_bool(),
            scope: culprit_model::MeasurementScope::Database,
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::collected(source_name.into(), 1),
        }),
    };
    let original = TelemetryRecord::Activity(serde_json::from_value(focus["original"].clone()).unwrap());
    let recovery = crate::test_support::captures::Recovery::capture(
        "profile-fixture",
        &"0".repeat(64),
        source,
        vec![original.clone()],
        512,
    );
    let manifest = &recovery.manifest;
    let export = ExportedRecord::new(&manifest.source, &manifest.capture, original).unwrap();
    let reference =
        DiagnosticEvidenceRef::from_export(&manifest.source, &manifest.capture_manifest_sha256, &export, 0).unwrap();
    focus["parent"] = serde_json::to_value(reference).unwrap();
    serde_json::from_value(point).unwrap()
}
fn input(evidence: &CurrentExecutionProfileEvidence) -> &ExecutionProfileNodeEvidence {
    evidence.nodes.iter().find(|node| node.node_id == 2).unwrap()
}

#[test]
fn actual_lightweight_native_512_keeps_unknown_kind_null_scans_zero_clocks_and_strict_refusal() {
    let point = native_point();
    assert!(point.is_valid());
    let original = point.clone();
    let MssqlExecutionProfiles::Observed { rows, .. } = &point.profiles else { panic!() };
    let row = rows.iter().find(|row| row.node_id == 2).unwrap();
    assert_eq!(row.counters.scans, None);
    assert_eq!(row.open_ticks.as_deref(), Some("0"));
    assert_eq!(row.close_ticks.as_deref(), Some("0"));
    assert!(point.relational_inputs.as_ref().unwrap().proof.is_none());
    let evidence = CurrentExecutionProfileEvidence::from_point(&point).unwrap();
    assert!(evidence.is_valid());
    let node = input(&evidence);
    assert_eq!(
        node.operator.as_ref().unwrap().relational_input.unwrap().qualified_kind(),
        culprit_model::plan::facts::RelationalInputKind::Unknown
    );
    assert_eq!(
        node.input_rows,
        Some(ExecutionInputRows::Unavailable { reason: ExecutionInputRowsUnavailable::RepeatedOrUnknownScans })
    );
    assert_eq!(
        node.output_so_far,
        Some(OutputRowsSoFar {
            returned: culprit_model::Counter::new(512),
            estimated: culprit_model::Counter::new(1),
            normalization_unavailable: ExecutionInputRowsUnavailable::RepeatedOrUnknownScans
        })
    );
    assert_eq!(point, original);
    let read: CurrentExecutionProfileEvidence =
        serde_json::from_slice(&serde_json::to_vec(&evidence).unwrap()).unwrap();
    assert_eq!(read, evidence);
}

#[test]
fn known_repeated_traversals_and_exact_zero_or_large_counts_remain_cumulative_not_single_scan_values() {
    for (returned, estimate) in [("512", "1"), ("0", "0"), ("9007199254740993", "9007199254740992")] {
        let mut point = native_point();
        let MssqlExecutionProfiles::Observed { rows, .. } = &mut point.profiles else { panic!() };
        let row = rows.iter_mut().find(|row| row.node_id == 2).unwrap();
        row.counters.rows_returned = Some(returned.into());
        row.counters.estimated_rows = Some(estimate.into());
        row.counters.scans = Some("2".into());
        row.counters.rebinds = Some("2".into());
        let evidence = CurrentExecutionProfileEvidence::from_point(&point).unwrap();
        assert!(evidence.is_valid());
        let node = input(&evidence);
        assert!(matches!(node.input_rows, Some(ExecutionInputRows::Unavailable { .. })));
        let output = node.output_so_far.as_ref().unwrap();
        assert_eq!((output.returned.to_string(), output.estimated.to_string()), (returned.into(), estimate.into()));
    }
}

#[test]
fn partial_parallel_multi_thread_missing_or_negative_counts_withhold_output_and_foreign_owner_refuses() {
    for defect in ["partial", "parallel", "two-threads", "null", "negative"] {
        let mut point = native_point();
        let MssqlExecutionProfiles::Observed { rows, operators, limited, .. } = &mut point.profiles else { panic!() };
        match defect {
            "partial" => *limited = true,
            "parallel" => {
                let MssqlExecutionOperators::Observed { nodes, .. } = operators else { panic!() };
                nodes.iter_mut().find(|node| node.node_id == 2).unwrap().parallel = Some(true);
            }
            "two-threads" => {
                let mut row = rows.iter().find(|row| row.node_id == 2).unwrap().clone();
                row.thread_id = 1;
                rows.push(row);
            }
            _ => {
                rows.iter_mut().find(|row| row.node_id == 2).unwrap().counters.rows_returned =
                    if defect == "null" { None } else { Some("-1".into()) }
            }
        }
        let evidence = CurrentExecutionProfileEvidence::from_point(&point).unwrap();
        assert!(evidence.is_valid());
        assert!(input(&evidence).output_so_far.is_none(), "{defect}");
    }
    let mut point = native_point();
    point.context.partition = SourcePartition::Target;
    assert!(CurrentExecutionProfileEvidence::from_point(&point).is_err());
}

#[test]
fn saved_output_pair_cannot_replace_range_values_strict_normalization_or_partial_scope() {
    let original = CurrentExecutionProfileEvidence::from_point(&native_point()).unwrap();
    for defect in ["value", "reason", "strict", "partial"] {
        let mut changed = original.clone();
        let node = changed.nodes.iter_mut().find(|node| node.node_id == 2).unwrap();
        match defect {
            "value" => node.output_so_far.as_mut().unwrap().returned = culprit_model::Counter::new(511),
            "reason" => {
                node.output_so_far.as_mut().unwrap().normalization_unavailable =
                    ExecutionInputRowsUnavailable::LimitedProfiles
            }
            "strict" => {
                node.input_rows = Some(ExecutionInputRows::SerialScan {
                    returned: culprit_model::Counter::new(512),
                    estimated: culprit_model::Counter::new(1),
                })
            }
            _ => changed.profiles_limited = true,
        }
        assert!(!changed.is_valid(), "{defect}");
    }
}
