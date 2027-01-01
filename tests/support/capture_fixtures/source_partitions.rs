use super::{
    CollectionDescription, ObjectDefinitionFact, ObjectDefinitionRecord, SnapshotDataset, SourceObservation,
    TelemetryRecord,
};
use crate::capture_fixtures::{
    activity::{activity_evidence_cases, activity_observation, assert_activity_capture},
    cached_runtime::cached_runtime_evidence_cases,
    object_definitions::object_definition_evidence_cases,
    queries::query_evidence,
};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_model::{
    ActivityScopeBasis,
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::plan_cache::{definitions::MssqlCachedPayload, runtime::CachedCounterDistribution};
use culprit_mssql::read_sources::query_store::PLAN_CACHE;
use culprit_mssql_portable::reports::statements::Twins;
use culprit_protocol::{ActivityPopulation, CollectionTarget, SourcePartition};

/// The native rows and logical database are identical. Only independently observed member/epoch/role facts vary.
pub fn replica_activity_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let (baseline, rows) = activity_evidence_cases().remove(0);
    [
        (Some("private-compute-a"), Some("start-a"), Some(true)),
        (Some("private-compute-b"), Some("start-a"), Some(false)),
        (Some("private-compute-a"), Some("new-start-a"), Some(true)),
        (Some("private-compute-a"), Some("start-a"), Some(false)),
        (None, None, Some(false)),
        (Some("private-compute-a"), None, None),
        (None, Some("start-a"), Some(false)),
    ]
    .into_iter()
    .map(|(member, epoch, writable)| {
        let mut source = baseline.clone();
        source.partition = SourcePartition::InstanceLocal {
            member: member.map(|id| SharedResourceIdentity {
                engine: source.target.engine(),
                kind: SharedResourceKind::Node,
                namespace: NativeIdentity::new("private-compute-namespace"),
                native: NativeIdentity::new(id),
            }),
            epoch: epoch.map(str::to_owned),
        };
        let qualified = source.partition.is_qualified();
        let SourceObservation::Activity { snapshot: frame, .. } = &mut source.observation else { unreachable!() };
        frame.epoch = epoch.map(str::to_owned);
        frame.database_writable = writable;
        frame.coverage = StateSourceCoverage::observed(source.source.clone(), rows.len() as u32, qualified);
        assert!(frame.is_valid());
        assert!(source.partition_is_consistent());
        (source, rows.clone())
    })
    .collect()
}

/// Replicated history belongs to the declared database, not the route that observed the retained interval.
pub fn replicated_history_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let (source, rows) = query_evidence();
    ["private-compute-a", "private-compute-b"]
        .into_iter()
        .map(|member| {
            let mut source = source.clone();
            source.partition = SourcePartition::Target;
            let SourceObservation::QueryHistory(history) = &mut source.observation else { unreachable!() };
            history.native_properties.insert("reader_member".into(), member.into());
            (source, rows.clone())
        })
        .collect()
}

pub fn assert_replica_activity_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    assert_activity_capture(capture, source, records);
    assert_eq!(capture.source().partition, source.partition);
    if !source.is_partition_qualified() {
        let frame = capture.source().observation.activity().unwrap();
        assert_eq!(frame.coverage.state, culprit_model::SourceState::Partial);
        assert!(!frame.coverage.complete_scope);
    }
}

/// One common statement is observed on both native instances; only the second read-serving member also observed
/// the other statement. All four families retain the same original native scope, without a Query Store join.
pub fn replica_workload_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let mut cases = Vec::new();
    for (member, writable, count) in [("native-primary", true, 1), ("native-secondary", false, 2)] {
        let partition = SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new(format!("{member}-machine"))
                    .qualified("kind", "sql-server-network-machine"),
                native: NativeIdentity::new(format!("{member}-instance")).qualified("kind", "sql-server-instance"),
            }),
            epoch: Some(format!("{member}-database-process-epoch")),
        };
        let (mut activity, _) = replica_activity_evidence_cases().remove(0);
        activity.partition = partition.clone();
        activity.target = culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "db",
            "ag-listener.invalid",
            1433,
            None,
        )
        .into();
        let SourceObservation::Activity { snapshot: frame, .. } = &mut activity.observation else { unreachable!() };
        frame.epoch = partition.native_epoch().map(str::to_owned);
        frame.database_writable = Some(writable);
        frame.native_rows = count;
        frame.observations = count;
        frame.coverage = StateSourceCoverage::collected(activity.source.clone(), count);
        let rows = (0..count)
            .map(|index| {
                let mut row =
                    activity_observation(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
                row.key.session.id = (61 + index).to_string();
                row.idle = true;
                row.key.request = None;
                row.key.transaction = Some(format!("native-transaction-{index}"));
                row.scope = ActivityScopeBasis::TransactionDatabase;
                row.open_transactions = Some(1);
                row.command = None;
                row.wait = None;
                row.waiting_on_lock = None;
                row.request_counters = None;
                row.statement_identity = None;
                row.elapsed_ms = None;
                row.transaction_age_ms = Some(Counter::new(1));
                TelemetryRecord::from(row)
            })
            .collect();
        cases.push((activity, rows));
        for dataset in [
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)),
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
            SnapshotDataset::RetainedPlans,
        ] {
            let (mut source, rows) = match dataset {
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)) => {
                    cached_runtime_evidence_cases().remove(1)
                }
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)) => {
                    object_definition_evidence_cases().remove(0)
                }
                SnapshotDataset::RetainedPlans => object_definition_evidence_cases().remove(1),
                _ => unreachable!(),
            };
            source.partition = partition.clone();
            // A caller's stable endpoint alias is deliberately identical: only native member/epoch facts isolate it.
            source.target = culprit_model::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "db",
                "ag-listener.invalid",
                1433,
                None,
            )
            .into();
            let source_name = match dataset {
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)) => "statement-runtime-cache",
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)) => {
                    "cached-definitions-state"
                }
                SnapshotDataset::RetainedPlans => "retained-plans-state",
                _ => unreachable!(),
            };
            source.source = source_name.into();
            let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
            snapshot.records = count;
            snapshot.sources = vec![StateSourceCoverage::collected(PLAN_CACHE.id.into(), count)];
            let mut twins = Twins::default();
            let records = (0..count).map(|index| workload_record(&rows[0], index, &mut twins)).collect();
            assert!(source.partition_is_consistent());
            cases.push((source, records));
        }
    }
    cases
}

/// Without their handles the statements of one read look the same, so `twins` numbers them as the reader does.
fn workload_record(original: &TelemetryRecord, index: u32, twins: &mut Twins) -> TelemetryRecord {
    let sql = if index == 0 {
        "SELECT COUNT_BIG(*) AS common_work FROM dbo.marker"
    } else {
        "SELECT MAX(DATALENGTH(owner)) AS secondary_work FROM dbo.marker"
    };
    let mut record = original.clone();
    let context = match &mut record {
        TelemetryRecord::Operational(culprit_core::Observation {
            source,
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlCachedRuntime(runtime),
                )),
            ..
        }) => {
            *source = PLAN_CACHE.id.into();
            runtime.executions = Some(Counter::new(1));
            runtime.context.source_text_bytes = Some(Counter::new(sql.encode_utf16().count() as u64 * 2));
            runtime.context.source_text_complete = true;
            for counter in runtime.counters.values_mut() {
                *counter = CachedCounterDistribution {
                    total: Counter::new(1),
                    last: Counter::new(1),
                    minimum: Counter::new(1),
                    maximum: Counter::new(1),
                };
            }
            &mut runtime.context
        }
        TelemetryRecord::ObjectDefinition(definition) => match &mut definition.fact {
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlCachedDefinition(native),
            )) => {
                native.module_parameters = None;
                native.relational_input_proof = None;
                native.statement = workload_payload_sql(sql);
                native.estimated_plan = workload_payload_plan(&workload_plan(sql, false, index));
                &mut native.context
            }
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlRetainedPlan(native),
            )) => {
                native.module_parameters = None;
                native.relational_input_proof = None;
                native.parameter_context_proof = None;
                native.statement = workload_payload_sql(sql);
                native.batch_plan = workload_payload_plan(&workload_plan(sql, true, index));
                native.statement_executions = Some(Counter::new(1));
                &mut native.context
            }
            _ => unreachable!(),
        },
        _ => unreachable!(),
    };
    context.identity.plan_handle = format!("0x0102030{index}").into();
    context.identity.sql_handle = format!("0x0506070{index}").into();
    context.identity.plan_generation = "1".into();
    twins.number(&mut context.identity).unwrap();
    context.query_hash = Some(format!("0x0123456789ABCDE{index}"));
    context.source_text_bytes = Some(Counter::new(sql.encode_utf16().count() as u64 * 2));
    context.source_text_complete = true;
    match record {
        TelemetryRecord::Operational(mut row) => {
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlCachedRuntime(runtime),
            )) = &row.body
            else {
                unreachable!()
            };
            row.key = runtime.context.identity.row_name().unwrap().into_text();
            TelemetryRecord::Operational(row)
        }
        TelemetryRecord::ObjectDefinition(row) => {
            TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(PLAN_CACHE.id.into(), row.fact).unwrap())
        }
        _ => unreachable!(),
    }
}

fn workload_payload_sql(raw: &str) -> MssqlCachedPayload {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    workload_payload(raw, DefinitionPayload::sql_with_grammar(raw, owner.grammar()))
}

fn workload_payload_plan(raw: &str) -> MssqlCachedPayload {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    workload_payload(raw, culprit_plans::redact::plan_in(raw, owner.plan_policy()))
}

fn workload_payload(raw: &str, payload: DefinitionPayload) -> MssqlCachedPayload {
    MssqlCachedPayload {
        source_utf16_bytes: Some(Counter::new(raw.encode_utf16().count() as u64 * 2)),
        native_sha256: Some(digest(raw.as_bytes()).into()),
        payload,
    }
}

fn workload_plan(sql: &str, actual: bool, index: u32) -> String {
    let runtime = if actual {
        r#"<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1" ActualExecutions="1" /></RunTimeInformation>"#
    } else {
        ""
    };
    format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="{sql}" QueryHash="0x0123456789ABCDE{index}" StatementType="SELECT"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="1" Parallel="false">{runtime}<TableScan><Object Database="[db]" Schema="[dbo]" Table="[marker]" /></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    )
}

/// A controlled whole-instance original uses the canonical EOF/receipt path; this is no native MI/cost qualification.
pub fn instance_activity_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let (baseline, mut rows) = activity_evidence_cases().remove(0);
    for (index, row) in rows.iter_mut().enumerate() {
        let TelemetryRecord::Activity(row) = row else { unreachable!() };
        row.scope = ActivityScopeBasis::InstanceMember;
        if index == 1 {
            row.database = Some("database-reported-other-db".into());
        }
    }
    [(rows.clone(), true), (rows[..2].to_vec(), false), (vec![], true)]
        .into_iter()
        .map(|(rows, complete)| {
            let mut source = baseline.clone();
            let member = SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("controlled-native-instance-namespace"),
                native: NativeIdentity::new("controlled-native-instance-member"),
            };
            source.target = CollectionTarget::Shared(member.clone());
            source.partition = SourcePartition::InstanceLocal {
                member: Some(member),
                epoch: Some(digest(b"controlled-native-instance-process")),
            };
            let SourceObservation::Activity { snapshot: frame, .. } = &mut source.observation else { unreachable!() };
            frame.epoch = source.partition.native_epoch().map(str::to_owned);
            frame.scope = culprit_model::MeasurementScope::Server;
            frame.population = ActivityPopulation::UserSessionsCurrentRequestsAndBlockers;
            frame.database_writable = None;
            frame.native_rows = rows.len() as u32;
            frame.observations = rows.len() as u32;
            frame.coverage = StateSourceCoverage::observed(source.source.clone(), rows.len() as u32, complete);
            if !complete {
                frame.coverage.stopped = Some(CollectionStop::RowLimit);
            }
            assert!(source.has_qualified_instance_activity());
            assert!(source.partition_is_consistent());
            (source, rows)
        })
        .collect()
}
