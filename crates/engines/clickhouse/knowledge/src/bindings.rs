//! Export this engine's public declarations without recursively taking ownership of their dependencies.

#[ts_rs::writer]
#[test]
fn export_engine_declarations() {
    use ts_rs::{Config, TS};

    let Some(directory) = std::env::var_os("CULPRIT_CLICKHOUSE_KNOWLEDGE_EXPORT_DIR") else { return };
    let mut sources = serde_json::Map::new();
    for (kind, source) in crate::evidence::OBSERVATION_SOURCES {
        let kind = serde_json::to_value(kind).unwrap();
        sources.insert(kind.as_str().unwrap().to_owned(), (*source).into());
    }
    let contents = serde_json::to_string_pretty(&sources).unwrap() + "\n";
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(std::path::Path::new(&directory).join("clickhouse-observation-sources.json"), contents).unwrap();

    let config = Config::from_env().with_out_dir(directory);
    crate::evidence::ClickHouseActivityMinute::export(&config).unwrap();
    crate::evidence::ClickHouseAsyncInsert::export(&config).unwrap();
    crate::evidence::ClickHouseCountedFailures::export(&config).unwrap();
    crate::evidence::CurrentRequestWork::export(&config).unwrap();
    crate::evidence::ClickHouseDiskSpace::export(&config).unwrap();
    crate::evidence::ClickHouseDistributedQueue::export(&config).unwrap();
    crate::evidence::ClickHouseSendingStop::export(&config).unwrap();
    crate::evidence::ClickHouseDistributedRegression::export(&config).unwrap();
    crate::evidence::ClickHouseExecution::export(&config).unwrap();
    crate::evidence::ClickHouseExecutionPressure::export(&config).unwrap();
    crate::evidence::ClickHouseFailure::export(&config).unwrap();
    crate::evidence::ClickHouseIncident::export(&config).unwrap();
    crate::evidence::ClickHouseInvestigation::export(&config).unwrap();
    crate::evidence::ClickHouseLoggedWork::export(&config).unwrap();
    crate::evidence::ClickHouseMention::export(&config).unwrap();
    crate::evidence::ClickHouseMerge::export(&config).unwrap();
    crate::evidence::ClickHouseMutation::export(&config).unwrap();
    crate::evidence::ClickHouseNodeMinute::export(&config).unwrap();
    crate::evidence::ClickHouseNodePressure::export(&config).unwrap();
    crate::evidence::ClickHouseNodeStatement::export(&config).unwrap();
    crate::evidence::ClickHouseNodeWork::export(&config).unwrap();
    crate::evidence::ClickHouseObservation::export(&config).unwrap();
    crate::evidence::ClickHousePartEvent::export(&config).unwrap();
    crate::evidence::ClickHousePartLimit::export(&config).unwrap();
    crate::evidence::ClickHousePartRetention::export(&config).unwrap();
    crate::evidence::ClickHouseParts::export(&config).unwrap();
    crate::evidence::ClickHousePartsMinute::export(&config).unwrap();
    crate::evidence::ClickHousePlanComparison::export(&config).unwrap();
    crate::evidence::ClickHousePopulation::export(&config).unwrap();
    crate::evidence::ClickHousePopulationPart::export(&config).unwrap();
    crate::evidence::ClickHousePostponement::export(&config).unwrap();
    crate::evidence::ClickHousePressureEvent::export(&config).unwrap();
    crate::evidence::ClickHousePressureMetric::export(&config).unwrap();
    crate::evidence::ClickHouseProcessInterval::export(&config).unwrap();
    crate::evidence::ClickHouseQueryFamily::export(&config).unwrap();
    crate::evidence::ClickHouseQueryResources::export(&config).unwrap();
    crate::evidence::ClickHouseQuerySample::export(&config).unwrap();
    crate::evidence::ClickHouseReplica::export(&config).unwrap();
    crate::evidence::ClickHouseReplicationTask::export(&config).unwrap();
    crate::evidence::ClickHouseRequestIdentity::export(&config).unwrap();
    crate::evidence::ClickHouseViewEvent::export(&config).unwrap();
    crate::evidence::ClickHouseWorkerExecution::export(&config).unwrap();
    crate::evidence::ClickHouseWorkerPoolMinute::export(&config).unwrap();
    crate::evidence::ClickHouseWorkerPoolWindow::export(&config).unwrap();
    crate::evidence::ClickhouseFact::export(&config).unwrap();
    crate::health::original::ClickHouseOriginalCondition::export(&config).unwrap();
    crate::own_conditions::ClickhouseCondition::export(&config).unwrap();
    crate::own_conditions::ClickhouseConditionFamily::export(&config).unwrap();
}
