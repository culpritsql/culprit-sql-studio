use super::{
    CollectionDescription, DiagnosticCheckpointPart, PagedSnapshotDescription, SourceObservation, TelemetryRecord,
};
use crate::Finding;
use crate::telemetry::{DIAGNOSTIC_CONTROLLER_VERSION, SnapshotDataset};
use crate::{DerivedChange, DerivedFinding};
use culprit_model::Counter;
use culprit_model::SourceContinuity;
use culprit_model::cause::{CauseId, CauseIdentity, CauseSubject, SubjectId};
use culprit_model::events::{EventKind, EventSource};
use culprit_model::{
    Severity,
    finding::{Actionability, Category, Confidence, Subject, SubjectKind},
};
use culprit_model::{derived_diagnosis::DerivedGuidance, identity::DatabaseIdentity};
use culprit_protocol::{CaptureExport, SourcePartition};

#[test]
fn normalization_defenses_require_the_source_for_activity_checkpoint_and_derived_rows() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = CollectionDescription {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "shop",
            "fixture.invalid",
            5432,
            None,
        )
        .into(),
        partition: SourcePartition::Target,
        source: "fixture".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::paged(PagedSnapshotDescription {
            dataset: SnapshotDataset::Settings,
            observed_from: "2020-01-01T00:00:00Z".into(),
            sources: vec!["settings".into()],
        }),
    };
    let actor = crate::telemetry::activity::tests::request("42");
    let incident = crate::derived_diagnosis::tests::incident();
    let checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        target: source.target.clone(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        input: incident.revision_reference.capture_ref(),
        part: 0,
        parts: 1,
        watch: None,
        ended: vec![],
        recorded: vec![],
        episodes: vec![],
    };
    let check = culprit_model::CheckId::parse("fixture").unwrap();
    let subject = SubjectId::of("fixture", &CauseSubject::Database).unwrap();
    let finding = DerivedFinding {
        advice_engine: None,
        analysis_id: incident.analysis_id.clone(),
        database: incident.database.clone(),
        display: incident.display.clone(),
        identity: CauseIdentity { id: CauseId::of(&subject, "fixture:derived").unwrap(), subject },
        finding: Finding {
            base: culprit_model::finding::Finding {
                id: culprit_model::FindingId::new(&check, "derived").unwrap(),
                check,
                category: Category::Queries,
                severity: Severity::Low,
                actionability: Actionability::Information,
                confidence: Confidence::High,
                title: "Derived finding".into(),
                summary: "Retained context".into(),
                subject: Subject { kind: SubjectKind::Database, name: "shop".into() },
                impact: Default::default(),
                metrics: vec![],
                queries: vec![],
                fix: None,
                verify: vec![],
                verification_basis: Default::default(),
                caveats: vec![],
                last_seen: None,
                inactive: false,
                facts: Default::default(),
            },
        },
        inputs: vec![incident.revision_reference.clone()],
        unlinked_inputs: None,
        case: incident.case.clone(),
        guidance: DerivedGuidance::HistoricalRequiresFreshVerification,
    };
    let change = DerivedChange {
        analysis_id: incident.analysis_id.clone(),
        database: incident.database.clone(),
        display: incident.display.clone(),
        change: crate::ChangeEvent::new(EventKind::Mark, EventSource::Mark, "deploy", "2020-01-01T00:00:00Z", "Marker"),
        inputs: vec![incident.revision_reference.clone()],
    };

    for (mut record, expected) in [
        (actor.into(), "telemetry.export.activity_source_present"),
        (TelemetryRecord::DiagnosticCheckpoint(checkpoint), "telemetry.export.checkpoint_source_is_diagnostics"),
        (
            TelemetryRecord::DerivedIncident(Box::new(incident)),
            "telemetry.export.derived_incident_source_is_derived_diagnosis",
        ),
        (
            TelemetryRecord::DerivedFinding(Box::new(finding)),
            "telemetry.export.derived_finding_source_is_derived_diagnosis",
        ),
        (
            TelemetryRecord::DerivedChange(Box::new(change)),
            "telemetry.export.derived_change_source_is_derived_diagnosis",
        ),
    ] {
        let outer = record
            .clone()
            .into_export(&source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .err()
            .unwrap();
        assert_eq!(outer.diagnostic().unwrap().locator(), Some("telemetry.export.stream_allowed"));
        let replay = record.validate_retained_native_row(&source).unwrap_err();
        assert_eq!(replay.diagnostic().unwrap().locator(), outer.diagnostic().unwrap().locator());
        let error = record
            .normalize_for_source(&source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .unwrap_err();
        assert_eq!(error.diagnostic().unwrap().locator(), Some(expected));
    }
}

#[test]
fn retained_typed_fixes_require_the_collection_owner_on_export_and_replay() {
    use culprit_model::{AdviceIdentifierQuote, AdvicePart, AdviceSql, StatementSqlSource, SuggestedSql};
    let (source, original) = crate::test_support::captures::finding();
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine()).unwrap();
    let foreign = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let foreign_id = foreign.id();
    let restricted = culprit_portable_roster::builtin_subset(std::slice::from_ref(&foreign_id)).unwrap();
    let prefix = owner.dialect().advice_fragments().intern("UPDATE STATISTICS ").unwrap();
    let advice = AdviceSql::from_parts(vec![
        AdvicePart::fragment(prefix),
        AdvicePart::identifier("orders82", AdviceIdentifierQuote::Strict),
    ]);
    let untyped = serde_json::to_value(&original).unwrap();
    assert!(untyped.get("advice_engine").is_none());
    assert_eq!(serde_json::from_value::<DerivedFinding>(untyped).unwrap(), original);
    for sql in [
        SuggestedSql::Advice(advice.clone()),
        SuggestedSql::Statement {
            text: "SELECT 'private-value';\n".into(),
            source: StatementSqlSource::User,
            follow_up: Some(advice.clone()),
        },
    ] {
        let mut row = original.clone();
        row.finding.fix = Some(culprit_model::Fix { summary: "Review statistics".into(), sql: Some(sql), cost: None });
        row.project_links(owner.spec());
        let capture = row.inputs[0].capture.clone();
        let exported =
            TelemetryRecord::export(&source, &capture, TelemetryRecord::DerivedFinding(Box::new(row))).unwrap();
        let bytes = serde_json::to_vec(&exported).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("private-value"));
        let replay = crate::telemetry::ExportedRecord::decode_current(&bytes).unwrap();
        assert_eq!(replay, exported);
        let TelemetryRecord::DerivedFinding(retained) = replay.record else { panic!("missing finding") };
        assert_eq!(retained.advice_engine.as_ref(), Some(&owner.id()));
        let wire = serde_json::to_value(&retained).unwrap();
        let decode = || serde_json::from_value::<DerivedFinding>(wire.clone());
        assert_eq!(culprit_model::with_engine_advice_fragments(owner, decode).unwrap(), *retained);
        assert!(culprit_model::with_engine_advice_fragments(foreign, decode).is_err());
        assert!(culprit_model::with_roster_advice_fragments(&restricted, None, decode).is_err());
        for tag in [None, Some("unregistered-engine"), Some(foreign_id.as_str())] {
            let mut forged = wire.clone();
            forged["advice_engine"] = serde_json::json!(tag);
            assert!(serde_json::from_value::<DerivedFinding>(forged).is_err());
        }
        let mut foreign_row = *retained;
        foreign_row.advice_engine = Some(foreign.id());
        let foreign_record = TelemetryRecord::DerivedFinding(Box::new(foreign_row));
        assert!(foreign_record.validate_retained_native_row(&source).is_err());
        assert!(TelemetryRecord::export(&source, &capture, foreign_record).is_err());
    }
}

#[test]
fn reopened_mysql_operational_counters_must_still_belong_to_their_original_native_source() {
    use crate::telemetry::StateSnapshotDescription;
    use culprit_model::{
        MeasurementScope, NativeIdentity, StateSourceCoverage,
        native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    };
    use culprit_mysql_knowledge::{
        ID,
        operations::{FILES, WAITS},
    };

    let roster = culprit_portable_roster::builtin_roster();
    let owner = crate::test_support::engine(&roster, &ID);
    let export = |source: &'static str, dataset| {
        let scope = MeasurementScope::Server;
        let sample = NativeCounterSet {
            identity: NativeIdentity::new("wait/io/file/innodb/innodb_data_file"),
            scope,
            counters: vec![NativeCounterSample {
                nature: CounterNature::Cumulative,
                ..NativeCounterSample::gauge("tasks", 1, CounterUnit::Count, scope, WAITS, "tasks")
            }],
            properties: [("timed".into(), "NO".into())].into(),
            ratios: vec![],
            ratio_gaps: vec![],
        };
        let row = crate::Observation::from_counters(source, sample).unwrap();
        let receipt = CollectionDescription {
            target: DatabaseIdentity::server(ID, "shop", "fixture.invalid", 3306, None).into(),
            partition: SourcePartition::Target,
            source: "mysql-operational".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset,
                observed_from: "2026-01-02T03:04:05Z".into(),
                observed_until: "2026-01-02T03:04:06Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(source.into(), 1)],
            }),
        };
        TelemetryRecord::Operational(row).into_export(&receipt, owner.spec())
    };
    export(WAITS, SnapshotDataset::Operational).unwrap();
    assert!(export(FILES, SnapshotDataset::Operational).is_err());
    assert!(export(WAITS, SnapshotDataset::Cleanup).is_err());
}

#[test]
fn non_mssql_targets_reject_mssql_counter_sets_operational_space_page_server_reads_and_pool_settings() {
    use crate::telemetry::{CollectionRequest, CollectionSelection, RuntimeMeasurement, StateSnapshotDescription};
    use culprit_model::{
        FileKind, MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
        native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
        resources::FileScope,
        runtime_measurement::{MeasurementValue, NativeMeasurementKey, StatementReferences},
    };
    use culprit_mssql::{
        resources::pool::settings::{MSSQL_POOL_SETTINGS_NAMESPACE, MSSQL_POOL_SETTINGS_SOURCE},
        resources::space::{OperationalSpace, StoragePopulation},
    };
    use culprit_mssql_portable::reports::page_reads::{PageServerReadAvailability, PageServerReadStatistics};
    use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES};
    use culprit_protocol::{
        CollectionBudget, CollectionSubject, QueryHistoryDescription,
        settings::{SettingDefaultSource, SettingNature, SettingObservation},
    };

    let perf_set = NativeCounterSet {
        identity: NativeIdentity::new("sys.dm_os_performance_counters")
            .qualified("native_object", "sys.dm_os_performance_counters"),
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample {
            key: "Memory Grants Pending".into(),
            value: MeasurementValue::count(1),
            unit: CounterUnit::Count,
            nature: CounterNature::Gauge,
            scope: MeasurementScope::Server,
            reset: culprit_model::ResetMarker::Unknown,
            native_object: "SQLServer:Memory Manager".into(),
            native_name: "Memory Grants Pending".into(),
            native_instance: None,
            native_type: Some("65792".into()),
        }],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: Default::default(),
    };
    assert!(
        crate::Observation::from_counters("forged-portable-source", perf_set.clone()).is_err(),
        "instance sys.dm_os_performance_counters sample must not fall through as Portable"
    );
    let valid_perf =
        crate::Observation::from_counters(culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id, perf_set)
            .unwrap();

    let clerks_set = NativeCounterSet {
        identity: NativeIdentity::new("MEMORYCLERK_SQLBUFFERPOOL")
            .qualified("native_object", "sys.dm_os_memory_clerks"),
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            "pages_kb",
            1024,
            CounterUnit::Kibibytes,
            MeasurementScope::Server,
            "sys.dm_os_memory_clerks",
            "pages_kb",
        )],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: Default::default(),
    };
    assert!(
        crate::Observation::from_counters(
            culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id,
            clerks_set.clone()
        )
        .is_err(),
        "non-performance-counter identity must not claim performance-counters source"
    );
    let valid_clerks =
        crate::Observation::from_counters(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id, clerks_set)
            .unwrap();

    let space_obs = crate::Observation::sample(
        crate::source_id::LOG_CAPACITY,
        "database",
        crate::ObservationBody::OperationalSpace(OperationalSpace {
            kind: FileKind::Log,
            population: StoragePopulation::DatabaseTransactionLog,
            observed_at: "2026-01-02T03:04:05Z".into(),
            database: Some("shop".into()),
            scope: FileScope::Database,
            native_name: None,
            total_bytes: Some(Counter::new(2048)),
            used_bytes: Some(Counter::new(1024)),
            limit_bytes: Some(Counter::new(4096)),
            growth_enabled: Some(true),
            reuse_wait: Some("NOTHING".into()),
            parts: vec![],
        }),
    );
    assert!(space_obs.is_valid_sample());
    assert!(space_obs.is_valid_sample_for(&MSSQL, crate::engines::native_spec_for_id(&MSSQL).samples()));

    let roster = culprit_portable_roster::builtin_roster();
    let pg_fixture: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
    let mysql_fixture: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mysql-demo.json")).unwrap();
    for (engine, port, base_fixture) in [(POSTGRES, 5432, pg_fixture), (MYSQL, 3306, mysql_fixture)] {
        let profile = crate::test_support::engine(&roster, &engine);
        let spec = profile.spec();
        let target: culprit_protocol::CollectionTarget =
            DatabaseIdentity::server(engine.clone(), "shop", "fixture.invalid", port, None).into();

        let samples = crate::native_spec(profile).samples();
        assert!(!valid_perf.is_valid_sample_for(&engine, samples));
        assert!(!valid_clerks.is_valid_sample_for(&engine, samples));
        assert!(!space_obs.is_valid_sample_for(&engine, samples));

        for row in [&valid_perf, &valid_clerks, &space_obs] {
            let mut draft = base_fixture.clone();
            draft.push_observation(row.clone());
            assert!(roster.admit_value(&draft).is_err());

            let op_source = CollectionDescription {
                target: target.clone(),
                partition: SourcePartition::Target,
                source: "operational".into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                    dataset: SnapshotDataset::Operational,
                    observed_from: "2026-01-02T03:04:00Z".into(),
                    observed_until: "2026-01-02T03:04:10Z".into(),
                    records: 1,
                    sources: vec![StateSourceCoverage::collected(row.source.as_str().into(), 1)],
                }),
            };
            assert!(TelemetryRecord::Operational(row.clone()).into_export(&op_source, spec).is_err());
            assert!(TelemetryRecord::Operational(row.clone()).validate_retained_native_row(&op_source).is_err());
        }

        // Page-server reads must be rejected on non-MSSQL query history.
        let mut history: QueryHistoryDescription = serde_json::from_value(serde_json::json!({
            "interval": { "native_id": "period-1", "from": "2026-01-02T03:00:00Z", "until": "2026-01-02T04:00:00Z" },
            "recording": { "kind": "throughout" },
            "query_ids": { "kind": "in-target" },
            "population_binding": { "kind": "unknown" },
            "waits": null,
            "dimensions": {},
            "native_properties": {}
        }))
        .unwrap();
        history.native_properties.insert("page_server_reads".into(), "native_hyperscale_statistics".into());
        let history_source = CollectionDescription {
            target: target.clone(),
            partition: SourcePartition::Target,
            source: "query-history".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::QueryHistory(history),
        };
        let history_request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::QueryHistory {
                from: "2026-01-02T03:00:00Z".into(),
                until: "2026-01-02T04:00:00Z".into(),
            },
            budget: CollectionBudget::default(),
        };
        assert!(history_source.matches_request(&history_request).is_err());

        let runtime = RuntimeMeasurement {
            key: NativeMeasurementKey {
                cohort: None,
                native: NativeIdentity::new("q1"),
                references: StatementReferences { query: None, plan: None },
            },
            executions: Counter::new(1),
            metrics: vec![],
            is_forced: None,
            first_execution_at: None,
            last_execution_at: None,
            page_server_reads: Some(Box::new(PageServerReadStatistics {
                availability: PageServerReadAvailability::Available,
                average_pages: Some(10.0),
                last_pages: Some("10".into()),
                minimum_pages: Some("10".into()),
                maximum_pages: Some("10".into()),
                standard_deviation_pages: Some(0.0),
            })),
        };
        assert!(TelemetryRecord::QueryRuntime(runtime.clone()).into_export(&history_source, spec).is_err());
        assert!(TelemetryRecord::QueryRuntime(runtime).validate_retained_native_row(&history_source).is_err());

        // MSSQL pool settings must be rejected on non-MSSQL targets and shared subjects.
        let shared_pool_request = CollectionRequest {
            subject: CollectionSubject::Shared {
                resource: SharedResourceIdentity {
                    engine: engine.clone(),
                    kind: SharedResourceKind::Pool,
                    namespace: NativeIdentity::new("ns"),
                    native: NativeIdentity::new("pool"),
                },
            },
            selection: CollectionSelection::source_snapshot(SnapshotDataset::Settings, MSSQL_POOL_SETTINGS_SOURCE),
            budget: CollectionBudget::default(),
        };
        assert!(shared_pool_request.validate().is_err());

        let db_pool_request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::source_snapshot(SnapshotDataset::Settings, MSSQL_POOL_SETTINGS_SOURCE),
            budget: CollectionBudget::default(),
        };
        let settings_source = CollectionDescription {
            target: target.clone(),
            partition: SourcePartition::Target,
            source: "settings".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Settings,
                observed_from: "2026-01-02T03:04:00Z".into(),
                observed_until: "2026-01-02T03:04:10Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(MSSQL_POOL_SETTINGS_SOURCE.into(), 1)],
            }),
        };
        assert!(settings_source.matches_request(&db_pool_request).is_err());

        let pool_setting = SettingObservation {
            source: MSSQL_POOL_SETTINGS_SOURCE.into(),
            namespace: MSSQL_POOL_SETTINGS_NAMESPACE.into(),
            name: "max_cpu".into(),
            scope: MeasurementScope::Pool,
            nature: SettingNature::Configuration,
            value: Some("100".into()),
            value_in_use: None,
            value_for_secondary: None,
            unit: Some("percent".into()),
            native_source: Some(MSSQL_POOL_SETTINGS_NAMESPACE.into()),
            native_context: None,
            pending_restart: None,
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        };
        assert!(!settings_source.accepts_setting(&pool_setting));
        assert!(TelemetryRecord::Setting(pool_setting.clone()).into_export(&settings_source, spec).is_err());
        assert!(TelemetryRecord::Setting(pool_setting).validate_retained_native_row(&settings_source).is_err());
    }
}
