//! Synthetic native tuning facts for physical schema and receipt conformance, without an SDK decoder or native work.
use super::{
    CollectionDescription, ExportedRecord, RowReceipt, SnapshotDataset, SourceObservation, StateSnapshotDescription,
    TelemetryRecord, TuningFact, TuningObservation,
};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_model::{
    coverage::StateSourceCoverage,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    time::SourceContinuity,
};
use culprit_mssql::workload_advice::originals::{
    NativeForcedPlan, NativeQueryHint, NativeTuningRecommendation, TuningPlanStatistics,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::tuning::QueryStoreScope;
use culprit_protocol::SourcePartition;
use serde_json::{Map, Value};

pub fn tuning_scope_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let scopes = [
        QueryStoreScope::Local,
        QueryStoreScope::ReplicaGroup { id: "7".into() },
        QueryStoreScope::ReplicaGroup { id: "8".into() },
        QueryStoreScope::Unknown,
    ];
    let mut records = Vec::new();
    for scope in scopes {
        records.push(TelemetryRecord::Tuning(TuningObservation {
            source: culprit_mssql::read_sources::query_store::FORCED_PLANS.id.into(),
            fact: TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlTuningForcedPlan(Box::new(NativeForcedPlan {
                    plan_scope: scope.clone(),
                    query_id: "3".into(),
                    plan_id: "9".into(),
                    failures: Counter::new(9_007_199_254_740_993),
                    last_failure_reason: None,
                    last_execution_at: Some("2020-01-01T06:00:00Z".into()),
                    forcing: Some("MANUAL".into()),
                    reset: culprit_model::ResetMarker::Unknown,
                })),
            )),
        }));
        records.push(TelemetryRecord::Tuning(TuningObservation {
            source: culprit_mssql::read_sources::query_store::TUNING_RECOMMENDATIONS.id.into(),
            fact: TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlTuningRecommendation(Box::new(NativeTuningRecommendation {
                    plan_scope: scope,
                    name: "PR_native".into(),
                    kind: "FORCE_LAST_GOOD_PLAN".into(),
                    reason: None,
                    state: Some("Active".into()),
                    state_reason: None,
                    score: Some(90),
                    query_id: Some("3".into()),
                    regressed: TuningPlanStatistics {
                        plan_id: Some("9".into()),
                        executions: Some(Counter::new(9_007_199_254_740_993)),
                        aborted: None,
                        avg_cpu_us: Some(10.5),
                        stdev_cpu_us: None,
                    },
                    recommended: TuningPlanStatistics {
                        plan_id: Some("8".into()),
                        executions: Some(Counter::new(2)),
                        aborted: Some(Counter::new(0)),
                        avg_cpu_us: Some(2.5),
                        stdev_cpu_us: Some(0.0),
                    },
                    script: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                    index: None,
                    valid_since_without_offset: None,
                    last_refresh_without_offset: None,
                    applied_without_offset: None,
                    valid_since_utc_estimate: None,
                    applied_utc_estimate: None,
                    last_execution_at: Some("2020-01-01T06:00:00Z".into()),
                    is_executable: None,
                    is_revertable: None,
                })),
            )),
        }));
    }
    let source = CollectionDescription {
        partition: SourcePartition::Target,
        target: culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "fixture",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        source: "native-tuning-scope-fixture".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Tuning)),
            observed_from: "2020-01-01T06:00:00Z".into(),
            observed_until: "2020-01-01T06:00:01Z".into(),
            records: records.len() as u32,
            sources: [
                culprit_mssql::read_sources::query_store::FORCED_PLANS.id,
                culprit_mssql::read_sources::query_store::TUNING_RECOMMENDATIONS.id,
            ]
            .map(|source| StateSourceCoverage::observed(source.into(), 4, false))
            .to_vec(),
        }),
    };
    (source, records)
}

/// Compare normalized physical values to the retained native fact. This is not a new readback decoder.
pub fn assert_tuning_scope_projection(row: &ExportedRecord, logical: &Map<String, Value>) {
    let TelemetryRecord::Tuning(observation) = &row.record else { panic!("tuning observation") };
    let fact = serde_json::to_value(&observation.fact).unwrap();
    assert_eq!(logical["NativeSource"], observation.source);
    let expected_kind =
        format!("{}:{}", fact["data"]["engine"].as_str().unwrap(), fact["data"]["fact"]["kind"].as_str().unwrap());
    assert_eq!(logical["FactKind"], expected_kind);
    assert_eq!(logical["FactKey"], observation.fact.key());
    let mut expected_details = fact["data"]["fact"]["data"].clone();
    for field in row.record.definition_payloads() {
        let pointer = field.pointer.strip_prefix("/record/data/fact/data/fact/data").expect("native tuning payload");
        let reference = logical["Details"].pointer(pointer).expect("projected native payload reference");
        assert_eq!(reference["pointer"], field.pointer.as_ref());
        // These fixtures retain unavailable payloads. Preparation adds their exact recovery pointer without
        // changing the native unavailable reason or any plan scope, counter, query or plan reference.
        assert!(matches!(field.payload, DefinitionPayload::Unavailable { .. }));
        expected_details.pointer_mut(pointer).unwrap()["pointer"] = Value::String(field.pointer.to_string());
    }
    assert_eq!(logical["Details"], expected_details);
    assert_eq!(logical["DetailSha256"], digest(&serde_json::to_vec(&expected_details).unwrap()));
    let record_id = row.record_id.as_deref().expect("a native tuning point has a record identity");
    assert_eq!(logical["RecordId"], record_id);
    assert_eq!(logical["NativePayloadDigest"], RowReceipt::from_export(row, 1).unwrap().payload_digest);
}

pub fn change_tuning_plan_scope(row: &mut ExportedRecord) {
    let TelemetryRecord::Tuning(observation) = &mut row.record else { panic!("tuning observation") };
    let scope = QueryStoreScope::ReplicaGroup { id: "99".into() };
    match &mut observation.fact {
        TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlTuningForcedPlan(value),
        )) => value.plan_scope = scope,
        TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlTuningRecommendation(value),
        )) => value.plan_scope = scope,
        _ => panic!("scoped native plan fact"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TuningCase {
    Complete,
    UnknownScopes,
    UnavailableDefinitions,
    Empty,
    UnavailableSource,
    LargeDefinition,
    LocalForcedPlan,
    LocalForcedRecovery,
}

pub fn tuning_evidence_cases() -> Vec<(TuningCase, CollectionDescription, Vec<TelemetryRecord>)> {
    [
        TuningCase::Complete,
        TuningCase::UnknownScopes,
        TuningCase::UnavailableDefinitions,
        TuningCase::Empty,
        TuningCase::UnavailableSource,
        TuningCase::LocalForcedPlan,
    ]
    .into_iter()
    .map(|case| {
        let (source, records) = tuning_evidence(case);
        (case, source, records)
    })
    .collect()
}

pub fn tuning_evidence(case: TuningCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    if matches!(case, TuningCase::LocalForcedPlan | TuningCase::LocalForcedRecovery) {
        let (_, mut records) = tuning_evidence(if case == TuningCase::LocalForcedRecovery {
            TuningCase::LargeDefinition
        } else {
            TuningCase::Complete
        });
        if case == TuningCase::LocalForcedPlan {
            records.truncate(1);
        }
        for record in &mut records {
            let TelemetryRecord::Tuning(row) = record else { unreachable!() };
            match &mut row.fact {
                TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlTuningForcedPlan(value),
                )) => {
                    value.plan_scope = QueryStoreScope::Local;
                    value.failures = Counter::new(0);
                    value.last_failure_reason = None;
                    value.last_execution_at = None;
                }
                TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlTuningRecommendation(value),
                )) => value.plan_scope = QueryStoreScope::Local,
                TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlTuningQueryHint(value),
                )) => value.scope = QueryStoreScope::Local,
                _ => {}
            }
        }
        let mut source = crate::capture_fixtures::object_definitions::qualified_source(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Tuning)),
            records.len(),
            culprit_model::SourceState::Collected,
        );
        source.source = "tuning-state".into();
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
        snapshot.observed_from = "2020-01-01T11:59:00Z".into();
        snapshot.observed_until = "2020-01-01T11:59:01Z".into();
        snapshot.sources = [
            culprit_mssql::read_sources::query_store::FORCED_PLANS.id,
            culprit_mssql::read_sources::query_store::TUNING_RECOMMENDATIONS.id,
            culprit_mssql::read_sources::query_store::TUNING_OPTIONS.id,
            culprit_mssql::read_sources::query_store::QUERY_HINTS.id,
        ]
        .into_iter()
        .map(|source| {
            StateSourceCoverage::observed(
                source.into(),
                records
                    .iter()
                    .filter(|record| matches!(record,TelemetryRecord::Tuning(row) if row.source==source))
                    .count() as u32,
                true,
            )
        })
        .collect();
        return (source, records);
    }
    if case == TuningCase::UnknownScopes {
        return tuning_scope_evidence();
    }
    let (mut source, original) = tuning_scope_evidence();
    let mut records = original[..2].to_vec();
    let TelemetryRecord::Tuning(forced) = &mut records[0] else { unreachable!() };
    let TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlTuningForcedPlan(value),
    )) = &mut forced.fact
    else {
        unreachable!()
    };
    value.last_failure_reason = Some("NO_PLAN".into());
    let TelemetryRecord::Tuning(recommendation) = &mut records[1] else { unreachable!() };
    let TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlTuningRecommendation(value),
    )) = &mut recommendation.fact
    else {
        unreachable!()
    };
    value.regressed.aborted = Some(Counter::new(9_007_199_254_740_993));
    value.recommended.aborted = Some(Counter::new(9_007_199_254_740_992));
    value.script = DefinitionPayload::sql_with_grammar(
        "EXEC sys.sp_query_store_force_plan @query_id=3, @plan_id=8",
        roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
    );
    records.push(TelemetryRecord::Tuning(TuningObservation {
        source: culprit_mssql::read_sources::query_store::TUNING_OPTIONS.id.into(),
        fact: TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlTuningAutomaticOption(
                culprit_mssql::workload_advice::AutomaticTuningOption {
                    name: "FORCE_LAST_GOOD_PLAN".into(),
                    desired: "ON".into(),
                    actual: "OFF".into(),
                    reason: Some("DISABLED".into()),
                },
            ),
        )),
    }));
    records.push(TelemetryRecord::Tuning(TuningObservation {
        source: culprit_mssql::read_sources::query_store::QUERY_HINTS.id.into(),
        fact: TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlTuningQueryHint(Box::new(NativeQueryHint {
                query_id: "3".into(),
                hint_id: "1".into(),
                scope: QueryStoreScope::ReplicaGroup { id: "7".into() },
                hint: DefinitionPayload::sql_with_grammar(
                    "OPTION(MAXDOP 1)",
                    roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
                ),
                failures: Counter::new(0),
                last_failure_reason: None,
                native_source: Some(0),
                native_source_name: Some("USER".into()),
                reset: culprit_model::ResetMarker::Unknown,
            })),
        )),
    }));
    match case {
        TuningCase::UnavailableDefinitions => {
            for record in &mut records {
                if let TelemetryRecord::Tuning(row) = record {
                    match &mut row.fact {
                        TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
                            culprit_core::facts::MssqlFact::MssqlTuningRecommendation(value),
                        )) => value.script = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
                        TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
                            culprit_core::facts::MssqlFact::MssqlTuningQueryHint(value),
                        )) => value.hint = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized },
                        _ => {}
                    }
                }
            }
        }
        TuningCase::LargeDefinition => {
            let TelemetryRecord::Tuning(row) = &mut records[1] else { unreachable!() };
            let TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlTuningRecommendation(value),
            )) = &mut row.fact
            else {
                unreachable!()
            };
            let script = format!(
                "SELECT {} FROM dbo.fixture",
                (0..400).map(|index| format!("column_{index}")).collect::<Vec<_>>().join(",")
            );
            value.script = DefinitionPayload::sql_with_grammar(
                &script,
                roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
            );
        }
        TuningCase::Empty | TuningCase::UnavailableSource => records.clear(),
        _ => {}
    }
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.records = records.len() as u32;
    snapshot.sources = [
        culprit_mssql::read_sources::query_store::FORCED_PLANS.id,
        culprit_mssql::read_sources::query_store::TUNING_RECOMMENDATIONS.id,
        culprit_mssql::read_sources::query_store::TUNING_OPTIONS.id,
        culprit_mssql::read_sources::query_store::QUERY_HINTS.id,
    ]
    .into_iter()
    .map(|source| {
        if case == TuningCase::UnavailableSource && source == culprit_mssql::read_sources::query_store::FORCED_PLANS.id
        {
            return StateSourceCoverage::unavailable(source.into(), culprit_model::ErrorCode::PermissionDenied, None);
        }
        let count = records
            .iter()
            .filter(|record| matches!(record, TelemetryRecord::Tuning(row) if row.source == source))
            .count() as u32;
        let definitions = [
            culprit_mssql::read_sources::query_store::TUNING_RECOMMENDATIONS.id,
            culprit_mssql::read_sources::query_store::QUERY_HINTS.id,
        ];
        let complete = case != TuningCase::UnavailableDefinitions || !definitions.contains(&source);
        StateSourceCoverage::observed(source.into(), count, complete)
    })
    .collect();
    (source, records)
}

pub fn assert_tuning_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    let roster = culprit_portable_roster::builtin_roster();
    assert!(capture.is_read_complete());
    assert_eq!(capture.source(), source);
    assert_eq!(capture.records().len(), records.len());
    for (index, record) in records.iter().enumerate() {
        let expected = ExportedRecord::new_in(
            source,
            capture.capture(),
            record.clone(),
            roster.require(&source.target.engine()).unwrap(),
        )
        .unwrap();
        let actual = &capture.records()[index];
        assert_eq!(serde_json::to_value(actual.row()).unwrap(), serde_json::to_value(&expected).unwrap());
        assert_eq!(actual.row_ordinal(), u32::try_from(index + 1).unwrap());
        assert_eq!(
            actual.native_payload_sha256(),
            RowReceipt::from_export(&expected, actual.row_ordinal()).unwrap().payload_digest
        );
    }
}
