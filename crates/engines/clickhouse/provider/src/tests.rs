use super::*;
use culprit_core::{
    Capability, SnapshotAcquisition, SnapshotDraft as Snapshot, TelemetryProvider, WorkloadKind, engine_ids,
};
#[test]
fn collector_declares_valid_database_recipes() {
    assert!(recipe_catalog_is_valid(&telemetry_recipes()));
    assert_eq!(crate::client::escaped("a\\b\nc\rd\t\0"), "a\\\\b\\nc\\rd\\t\\0");
}

#[tokio::test]
#[ignore = "dev/smoke-clickhouse-source.py supplies a disposable HTTP endpoint"]
async fn disposable_http_source() {
    let roster = culprit_portable_roster::builtin_roster();
    use std::env;
    let spec = ConnectionSpec {
        engine: Some(engine_ids::CLICKHOUSE),
        host: "127.0.0.1".into(),
        port: Some(env::var("CULPRIT_TEST_CLICKHOUSE_PORT").unwrap().parse().unwrap()),
        user: Some("source_reader".into()),
        database: Some("orders".into()),
        password: Some(env::var("CULPRIT_TEST_CLICKHOUSE_PASSWORD").unwrap().into()),
        auth: culprit_core::AuthKind::Password,
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    };
    // Losing workload visibility still leaves independently authorized catalog evidence.
    let restricted_spec = ConnectionSpec { user: Some("catalog_reader".into()), ..spec.copy_with_credentials() };
    let restricted = ClickHouseProvider::new(&restricted_spec, test_owner(), None).unwrap();
    let catalog_only = restricted
        .acquire("restricted", &SnapshotOptions::default())
        .await
        .map(SnapshotAcquisition::from_clickhouse)
        .and_then(|input| input.compose(restricted.engine(), &culprit_portable_roster::builtin_roster()))
        .unwrap();
    assert!(catalog_only.tables.iter().any(|t| t.name == "events"), "{:?}", catalog_only.notes);
    assert!(catalog_only.workload.is_none(), "{:?}", catalog_only.workload.as_ref().map(|w| w.query_count));
    assert_eq!(catalog_only.source_outcome("workload").unwrap().state, culprit_core::SourceState::Unavailable);
    assert!(catalog_only.server.missing.iter().any(|entry| entry.capability == Capability::TerminalQueryLog));
    assert!(!catalog_only.server.missing.iter().any(|entry| entry.capability == Capability::QueryLog));
    assert_eq!(restricted.source_shutdown(), SourceShutdown::Quiescent);
    let provider = ClickHouseProvider::new(&spec, test_owner(), None).unwrap();
    assert_eq!(provider.probe().await.unwrap().database, "orders");
    let snapshot = provider
        .acquire("test", &SnapshotOptions::default())
        .await
        .map(SnapshotAcquisition::from_clickhouse)
        .and_then(|input| input.compose(provider.engine(), &culprit_portable_roster::builtin_roster()))
        .unwrap();
    verify_sampled_plans(&provider, &restricted, &snapshot).await;
    assert!(snapshot.server.has(Capability::TerminalQueryLog));
    assert!(!snapshot.server.has(Capability::QueryLog));
    assert_eq!(snapshot.workload.as_ref().unwrap().kind(), Some(WorkloadKind::TerminalQueryLog));
    assert!(
        snapshot
            .workload
            .as_ref()
            .is_some_and(|w| w.queries.iter().any(|q| q.executions == 2.0 && q.text.contains("SELECT sum(n)"))),
        "{:?}",
        snapshot.notes
    );
    assert!(
        culprit_core::facts::clickhouse::observations(&snapshot)
            .any(|f| matches!(f,ClickHouseObservation::Failure(row) if row.exception_name=="TOO_MANY_PARTS")),
        "{:?}",
        snapshot.notes
    );
    let report = culprit_core::analysis::Pipeline::builtin()
        .run_admitted(snapshot.clone(), &roster, roster.require(&engine_ids::CLICKHOUSE).unwrap())
        .unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.check == "clickhouse-health" && finding.summary.contains("TOO_MANY_PARTS"))
    );
    assert!(
        snapshot.workload.as_ref().and_then(|w| w.timeline.as_ref()).is_some_and(|t| !t.is_empty()),
        "missing timeline: {:?}",
        snapshot.notes
    );
    if let Some(path) = env::var_os("CULPRIT_TEST_CLICKHOUSE_SNAPSHOT") {
        let shared = culprit_core::redact::redact_snapshot_in(
            &culprit_core::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap(),
        )
        .unwrap();
        std::fs::write(path, serde_json::to_string_pretty(&shared).unwrap() + "\n").unwrap();
    }
    for incident in [
        ClickHouseIncident::PartsLimit,
        ClickHouseIncident::MaterializedViewFailure,
        ClickHouseIncident::QueryLimit,
        ClickHouseIncident::MutationFailure,
        ClickHouseIncident::AsyncInsertFailure,
        ClickHouseIncident::ExternalAggregation,
        ClickHouseIncident::ExternalJoin,
        ClickHouseIncident::ExternalSort,
    ] {
        assert!(
            culprit_core::facts::clickhouse::observations(&snapshot).any(|point| point.incident() == Some(incident)),
            "{incident:?}"
        );
    }
    let workload = snapshot.workload.as_ref().unwrap();
    let period = culprit_core::changes::Period {
        start: workload.window_start.clone().unwrap(),
        end: workload.window_end.clone().unwrap(),
    };
    let comparison = provider.period_stats(&period, &period, None).await.unwrap();
    assert_eq!(comparison.baseline_total, comparison.recent_total);
    assert_eq!(comparison.baseline_total.executions, Some(workload.total_executions));
    assert!(snapshot.tables.iter().any(|t| t.name == "events" && t.rows == Some(3.0)));
    assert!(snapshot.columns.iter().any(|c| c.table == "events" && c.name == "n"));
    let result = provider.run("SELECT n FROM events ORDER BY n", 2).await.unwrap();
    assert_eq!(result.rows.len(), 2);
    assert!(result.truncated);
    assert!(provider.run("DROP TABLE orders.events", 1).await.is_err());
    verify_interrupted_read(&provider).await;
    let statement = "SELECT n FROM events ORDER BY n DESC";
    let unlimited = provider.explain(statement, ExplainMode::Estimated).await.unwrap();
    assert_eq!(unlimited.parsed.plan.engine, engine_ids::CLICKHOUSE);
    assert!(!unlimited.parsed.plan.nodes().iter().any(|node| node.op == "Limit"));
    let pruning = provider.explain("SELECT sum(n) FROM events WHERE n < 2", ExplainMode::Estimated).await.unwrap();
    assert!(pruning.parsed.plan.nodes().iter().any(|node| node.props.keys().any(|key| key.ends_with("Granules"))));
    let limited = provider.explain(&format!("{statement} LIMIT 1"), ExplainMode::Estimated).await.unwrap();
    assert!(limited.parsed.plan.nodes().iter().any(|node| node.op == "Limit"));
    assert!(provider.live().await.unwrap().processes.iter().all(|s| !s.id.starts_with("culprit-")));
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: Default::default(),
    };
    let baseline = telemetry_recipes().remove(0);
    let RecipeAdmission::BuiltinSafety(policy) = baseline.admission else { panic!() };
    assert!(verify_builtin_safety(&policy).unwrap());
    let request = CollectionRequest { budget: baseline.budget.clone(), ..request };
    let active = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let flag = active.clone();
    let admission =
        SourceProfileAdmission::for_builtin(digest(b"route"), *policy, None, request.budget.clone(), move || {
            flag.load(std::sync::atomic::Ordering::Acquire)
        })
        .unwrap();
    let mut source = provider.telemetry_source_for_safety(&request, &admission).unwrap();
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    assert_eq!(diagnostic_original_source_kind(&description), Some(DiagnosticSourceKind::ClickHouseOperational));
    let mut cursor = None;
    let mut failures = 0;
    let mut saw_redacted_sample = false;
    let mut spill_request = None;
    loop {
        match source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap() {
            CollectionRead::Page { records, next_cursor } => {
                for record in records {
                    if let TelemetryRecord::Operational(culprit_core::Observation {
                        body:
                            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
                                culprit_core::facts::ClickhouseFact::Observation(point),
                            )),
                        ..
                    }) = &record
                        && let ClickHouseObservation::QueryFamily(family) = point.as_ref()
                        && let DefinitionPayload::Available { text, .. } = &family.sample
                        && text.contains("countIf")
                    {
                        assert!(!text.contains("fixture-private-value"));
                        assert!(family.population.executions >= family.executions);
                        saw_redacted_sample = true;
                    }
                    if matches!(&record,TelemetryRecord::Operational(culprit_core::Observation { body:culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(culprit_core::facts::ClickhouseFact::Observation(fact))), .. }) if matches!(fact.as_ref(),ClickHouseObservation::Failure(row) if row.exception_code==252))
                    {
                        assert!(matches!(
                            DiagnosticOriginalCondition::from_record(&description, &record),
                            Some(DiagnosticOriginalCondition::ClickHouse(ClickHouseOriginalCondition {
                                incident: ClickHouseIncident::PartsLimit,
                                ..
                            }))
                        ));
                    }
                    if let Some(ClickHouseObservation::ExecutionPressure(pressure)) = record.clickhouse_observation()
                        && pressure.request.query_id == "observed-aggregation-spill"
                        && pressure.event == ClickHousePressureEvent::ExternalAggregationCompressedBytes
                    {
                        let condition = DiagnosticOriginalCondition::from_record(&description, &record).unwrap();
                        assert_eq!(
                            condition.recorded_execution_selector(),
                            Some(RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution))
                        );
                        spill_request = Some(pressure.request.clone());
                    }
                    if matches!(record,TelemetryRecord::Operational(culprit_core::Observation { body:culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(culprit_core::facts::ClickhouseFact::Observation(ref fact))), .. }) if matches!(fact.as_ref(),ClickHouseObservation::Failure(_)))
                    {
                        failures += 1;
                    }
                }
                cursor = next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
            other => panic!("unexpected page {other:?}"),
        }
    }
    assert!(failures > 0);
    assert!(saw_redacted_sample);
    assert!(matches!(source.finish().await.unwrap(), SourceCompletion::Verified | SourceCompletion::Snapshot { .. }));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let pressure_focus = ClickHouseInvestigation {
        target: snapshot.identity.clone().unwrap(),
        request: spill_request.expect("scheduled baseline must retain the spill execution"),
        earlier_request: None,
        table: None,
    };
    let mut focused = provider
        .telemetry_source(&CollectionRequest {
            selection: culprit_core::facts::clickhouse::investigation_selection(Box::new(pressure_focus.clone())),
            ..request.clone()
        })
        .unwrap();
    focused.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        focused.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("expected native execution evidence")
    };
    assert!(records.iter().filter_map(TelemetryRecord::clickhouse_observation).any(|point| matches!(point,
        ClickHouseObservation::Execution(row) if row.focus == pressure_focus.request
            && row.profile.get("ExternalAggregationCompressedBytes").is_some_and(|bytes| *bytes >= 64 << 20))));
    focused.finish().await.unwrap();
    assert_eq!(focused.close().await, SourceShutdown::Quiescent);
    let mut retired = provider.telemetry_source_for_safety(&request, &admission).unwrap();
    active.store(false, std::sync::atomic::Ordering::Release);
    assert!(provider.telemetry_source_for_safety(&request, &admission).is_err());
    assert!(retired.describe().await.is_err());
    assert_eq!(retired.close().await, SourceShutdown::Quiescent);
    let (position, _) = snapshot.queries().iter().enumerate().find(|(_, q)| q.text.contains("SELECT sum(n)")).unwrap();
    let checked = snapshot.checked_pair().unwrap();
    let resources = checked.native().workload.queries[&position].costs.as_ref().unwrap().clickhouse.as_ref().unwrap();
    assert_eq!(resources.latency_samples, 2);
    let sample = &resources.examples[0];
    let selection = culprit_core::facts::clickhouse::investigation_selection(Box::new(ClickHouseInvestigation {
        target: snapshot.identity.clone().unwrap(),
        request: sample.focus.clone(),
        earlier_request: None,
        table: None,
    }));
    let mut reader = provider.telemetry_source(&CollectionRequest { selection, ..request.clone() }).unwrap();
    reader.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        reader.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    assert!(
        matches!(records.as_slice(),[TelemetryRecord::Operational(row)] if matches!(&row.body,culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(culprit_core::facts::ClickhouseFact::Observation(point))) if matches!(point.as_ref(), ClickHouseObservation::Execution(e) if e == sample)))
    );
    reader.finish().await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let failure = culprit_core::facts::clickhouse::observations(&snapshot)
        .find_map(|f| match f {
            ClickHouseObservation::Failure(row) if row.exception_code == 252 => Some(row),
            _ => None,
        })
        .unwrap();
    let focus = ClickHouseInvestigation {
        target: snapshot.identity.clone().unwrap(),
        request: failure.request(),
        earlier_request: None,
        table: Some("events".into()),
    };
    let request = CollectionRequest {
        selection: culprit_core::facts::clickhouse::investigation_selection(Box::new(focus)),
        ..request
    };
    let recipe = telemetry_recipes().remove(1);
    let request = CollectionRequest { budget: request.budget.intersection(&recipe.budget), ..request };
    let admission_scope = RecipeCostScope::RecordedExecution(DiagnosticScope::from_source(&description).unwrap());
    let RecipeAdmission::BuiltinSafety(policy) = recipe.admission else { panic!() };
    let profile = SourceProfileAdmission::for_builtin(
        digest(b"native-followup"),
        *policy,
        Some(admission_scope),
        request.budget.clone(),
        || true,
    )
    .unwrap();
    let mut focused = provider.telemetry_source_for_safety(&request, &profile).unwrap();
    let detail = focused.describe().await.unwrap();
    assert!(detail.matches_request(&request).is_ok());
    let CollectionRead::Page { records, .. } =
        focused.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    assert!(records.iter().any(|r| matches!(r,TelemetryRecord::Operational(row) if matches!(&row.body,culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(culprit_core::facts::ClickhouseFact::Observation(o))) if matches!(o.as_ref(),ClickHouseObservation::Execution(_))))));
    assert!(records.iter().any(|r| matches!(r,TelemetryRecord::Operational(row) if matches!(&row.body,culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(culprit_core::facts::ClickhouseFact::Observation(o))) if matches!(o.as_ref(),ClickHouseObservation::PartEvent(_))))));
    assert!(focused.finish().await.is_ok());
    assert_eq!(focused.close().await, SourceShutdown::Quiescent);

    // A caller with the previous five-query ceiling still gets its original execution and table history.
    let mut request = request;
    request.budget.max_queries = 5;
    let mut focused = provider.telemetry_source(&request).unwrap();
    let description = focused.describe().await.unwrap();
    let sources = &description.observation.snapshot().unwrap().sources;
    assert!(
        sources
            .iter()
            .any(|row| row.source == "system.query_metric_log" && row.stopped == Some(CollectionStop::QueryLimit))
    );
    assert!(sources.iter().any(|row| row.source == "system.part_log" && row.records > 0));
    assert!(matches!(
        focused.read_page(TelemetryStream::OperationalSamples, None).await.unwrap(),
        CollectionRead::Page { .. }
    ));
    assert_eq!(focused.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(focused.query_count(), 5);
    assert_eq!(focused.close().await, SourceShutdown::Quiescent);
}

async fn verify_sampled_plans(provider: &ClickHouseProvider, restricted: &ClickHouseProvider, snapshot: &Snapshot) {
    let expected = match std::env::var("CULPRIT_TEST_CLICKHOUSE_LOGGED_PLANS").as_deref() {
        Ok("0") => false,
        Ok("1") => true,
        _ => panic!("the fixture must identify whether the server supports logged plans"),
    };
    let target = snapshot.identity.as_ref().unwrap();
    let queries = snapshot.queries();
    let (position, query) =
        queries.iter().enumerate().find(|(_, q)| q.executions == 2.0 && q.text.contains("SELECT sum(n)")).unwrap();
    let checked = snapshot.checked_pair().unwrap();
    let resources = checked.native().workload.queries[&position].costs.as_ref().unwrap().clickhouse.as_ref().unwrap();
    let plan = provider.sampled_execution_plan_with_resources(target, &query.id, resources).await.unwrap();
    assert_eq!(plan.is_some(), expected);
    if let Some(plan) = plan {
        assert_eq!(plan.kind, culprit_core::PlanKind::Actual);
        assert!(plan.nodes().iter().any(|node| node.act_rows.is_some_and(|n| n > 0.)));
        let period = plan.facts().recorded_execution.as_ref().unwrap();
        let examples = &resources.examples;
        assert!(examples.iter().any(|e| {
            let at = |micros| crate::identity::instant(chrono::DateTime::from_timestamp_micros(micros).unwrap());
            period.start == at(e.focus.started_us) && period.end == at(e.focus.ended_us)
        }));
    }
    let (position, unlogged) = queries
        .iter()
        .enumerate()
        .find(|(_, q)| q.text.contains("countIf") && q.text.contains("fixture-private-value"))
        .unwrap();
    let unlogged_resources =
        checked.native().workload.queries[&position].costs.as_ref().unwrap().clickhouse.as_ref().unwrap();
    assert!(
        provider
            .sampled_execution_plan_with_resources(target, &unlogged.id, unlogged_resources)
            .await
            .unwrap()
            .is_none()
    );
    assert!(restricted.sampled_execution_plan_with_resources(target, &query.id, resources).await.unwrap().is_none());
    assert_eq!(restricted.source_shutdown(), SourceShutdown::Quiescent);
}

/// Dropping the consumer cannot authorize the next read until the native request actually returns.
async fn verify_interrupted_read(provider: &ClickHouseProvider) {
    use std::time::Duration;
    let request = provider.run("SELECT sleep(0.5)", 1);
    assert!(tokio::time::timeout(Duration::from_millis(50), request).await.is_err());
    assert_eq!(provider.source_shutdown(), SourceShutdown::Unconfirmed);
    assert!(provider.probe().await.is_err());
    tokio::time::timeout(Duration::from_secs(5), async {
        while provider.source_shutdown() != SourceShutdown::Quiescent {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server confirms completion of the outstanding request");
    assert!(provider.probe().await.is_ok());
}
