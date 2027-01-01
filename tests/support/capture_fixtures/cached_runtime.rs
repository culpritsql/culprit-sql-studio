//! Completed native statement work retains the exact cache identity and optional spill-page distribution.
use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use crate::capture_fixtures::fixture;
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity, workload::StatementOrigin};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::plan_cache::runtime::{
    CachedCounterDistribution, CachedRuntimeMetric, CachedStatementContext, CachedStatementRuntime,
};
use culprit_mssql::reads::ReadRow as _;
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;

pub fn cached_runtime_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    [None, Some(0), Some(9_007_199_254_740_993)]
        .into_iter()
        .map(|spilled_pages| {
            let mut counters = CachedRuntimeMetric::ALL
                .into_iter()
                .filter(|metric| metric.is_required())
                .map(|metric| (metric, distribution(17)))
                .collect::<std::collections::BTreeMap<_, _>>();
            if let Some(pages) = spilled_pages {
                counters.insert(CachedRuntimeMetric::SpilledPages, distribution(pages));
            }
            let native = CachedStatementRuntime {
                context: CachedStatementContext {
                    identity: CachedStatementIdentity {
                        twin: 0,
                        plan_handle: "0x01020304".into(),
                        sql_handle: "0x05060708".into(),
                        statement_start_bytes: 0,
                        statement_end_bytes: -1,
                        created_without_offset: "2020-01-01T11:00:00.003".into(),
                        plan_generation: "2".into(),
                    },
                    database_id: 7,
                    query_hash: Some("0x0123456789ABCDEF".into()),
                    origin: StatementOrigin::Application,
                    monitoring_template_id: None,
                    source_text_bytes: None,
                    source_text_complete: false,
                },
                query_plan_hash: Some("0xFEDCBA9876543210".into()),
                executions: Some(Counter::new(9_007_199_254_740_993)),
                counters,
                last_execution_without_offset: Some("2020-01-01T11:59:00.007".into()),
                reset: culprit_model::ResetMarker::Unknown,
            };
            assert!(native.is_valid());
            let source_id = culprit_mssql::read_sources::query_store::PLAN_CACHE.id;
            let record = TelemetryRecord::Operational(culprit_core::Observation::sample(
                source_id,
                native.context.identity.row_name().unwrap().into_text(),
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::MssqlFact::MssqlCachedRuntime(Box::new(native)),
                )),
            ));
            let (manifest, _) = fixture();
            let source = CollectionDescription {
                partition: culprit_protocol::SourcePartition::Target,
                target: manifest.source.target,
                source: "statement-runtime-cache".into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)),
                    observed_from: "2020-01-01T12:00:00Z".into(),
                    observed_until: "2020-01-01T12:00:01Z".into(),
                    records: 1,
                    sources: vec![StateSourceCoverage::collected(source_id.into(), 1)],
                }),
            };
            (source, vec![record])
        })
        .collect()
}

fn distribution(value: u64) -> CachedCounterDistribution {
    CachedCounterDistribution {
        total: Counter::new(value),
        last: Counter::new(value),
        minimum: Counter::new(0),
        maximum: Counter::new(value),
    }
}
