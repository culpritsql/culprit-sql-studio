use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeQueryIdentity,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    time::SourceContinuity,
};
use culprit_mysql_knowledge::digest_history::{MYSQL_DIGEST_CAPTURE, MYSQL_DIGEST_SOURCE};
use culprit_postgres_knowledge::paged_capture::POSTGRES_STATEMENT_COUNTERS_SOURCE;
use culprit_protocol::{SourcePartition, StatementCounter, StatementCounterSample};
use culprit_yugabyte_knowledge::statements::SOURCE as NODE_STATEMENTS;

/// Native cumulative points keep exact values and reset uncertainty. No interval or query definition is supplied.
pub fn statement_work_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let tables = vec![
        metric(RuntimeMetricKey::TemporaryTables, RuntimeMetricUnit::Count, u64::MAX),
        metric(RuntimeMetricKey::TemporaryDiskTables, RuntimeMetricUnit::Count, 9_007_199_254_740_993),
        metric(RuntimeMetricKey::SortMergePasses, RuntimeMetricUnit::Count, 0),
    ];
    let blocks = vec![
        metric(RuntimeMetricKey::TemporaryBlocksRead, RuntimeMetricUnit::Pages { bytes_per_page: 8192 }, 0),
        metric(
            RuntimeMetricKey::TemporaryBlocksWritten,
            RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
            9_007_199_254_740_993,
        ),
        StatementCounter {
            key: RuntimeMetricKey::TemporaryReadTime,
            unit: RuntimeMetricUnit::Microseconds,
            total: MeasurementValue::Real(1500.25),
        },
        metric(RuntimeMetricKey::TemporaryWriteTime, RuntimeMetricUnit::Nanoseconds, 0),
    ];
    let mut mixed = tables.clone();
    mixed.extend(blocks.clone());
    let unknown = vec![metric(RuntimeMetricKey::Native("opaque-native-counter".into()), RuntimeMetricUnit::Count, 99)];
    [
        (
            culprit_portable_roster::engine_ids::MYSQL,
            vec![tables, vec![metric(RuntimeMetricKey::TemporaryDiskTables, RuntimeMetricUnit::Count, 0)]],
            true,
            false,
        ),
        (culprit_portable_roster::engine_ids::POSTGRES, vec![blocks, unknown.clone()], true, false),
        (culprit_portable_roster::engine_ids::YUGABYTE, vec![mixed, unknown], false, false),
        (culprit_portable_roster::engine_ids::MYSQL, vec![], true, false),
        (culprit_portable_roster::engine_ids::MYSQL, vec![], false, true),
    ]
    .into_iter()
    .map(|(engine, samples, complete, unavailable)| {
        let (capture, source) = match engine.as_str() {
            "mysql" => (MYSQL_DIGEST_CAPTURE, MYSQL_DIGEST_SOURCE),
            "postgres" => (POSTGRES_STATEMENT_COUNTERS_SOURCE, "pg_stat_statements"),
            _ => (NODE_STATEMENTS, NODE_STATEMENTS),
        };
        let records = samples.into_iter().enumerate().map(|(index, totals)| record(source, index, totals));
        let records = records.collect::<Vec<_>>();
        let coverage = if unavailable {
            StateSourceCoverage::unavailable(source.into(), culprit_model::ErrorCode::PermissionDenied, None)
        } else {
            StateSourceCoverage::observed(source.into(), records.len() as u32, complete)
        };
        (
            CollectionDescription {
                partition: culprit_protocol::SourcePartition::Target,
                target: culprit_model::DatabaseIdentity::server(engine, "db", "fixture.invalid", 5432, None).into(),
                source: capture.into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                    dataset: SnapshotDataset::StatementCounters,
                    observed_from: "2020-01-01T12:00:00Z".into(),
                    observed_until: "2020-01-01T12:00:01Z".into(),
                    records: records.len() as u32,
                    sources: vec![coverage],
                }),
            },
            records,
        )
    })
    .chain(node_statement_work_evidence_cases())
    .chain(statement_outcome_evidence_cases())
    .collect()
}

/// Source-declared outcome counts use exactly the MySQL/MariaDB native schema/digest identity and unknown reset.
pub fn statement_outcome_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    [
        ("app", Some(9_007_199_254_740_993), Some(0), true),
        ("other", Some(u64::MAX), Some(7), false),
        ("app", None, Some(u64::MAX), true),
        ("app", None, None, false),
    ]
    .into_iter()
    .map(|(database, errors, warnings, complete)| {
        let mut totals = vec![metric(RuntimeMetricKey::Executions, RuntimeMetricUnit::Count, 17)];
        for (key, value) in [(RuntimeMetricKey::Errors, errors), (RuntimeMetricKey::Warnings, warnings)] {
            if let Some(value) = value {
                totals.push(metric(key, RuntimeMetricUnit::Count, value));
            }
        }
        let sample = StatementCounterSample {
            member: None,
            identity: NativeQueryIdentity {
                query_id: "0123456789abcdef0123456789abcdef".into(),
                qualifiers: [("schema".into(), database.into())].into(),
            },
            scope: culprit_model::MeasurementScope::Database,
            observed_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00.123456Z").unwrap(),
            reset: culprit_model::ResetMarker::Unknown,
            totals,
            distributions: vec![],
        };
        let records = vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
            MYSQL_DIGEST_SOURCE,
            sample.key().unwrap(),
            culprit_core::ObservationBody::StatementCounters(Box::new(sample)),
        ))];
        let description = CollectionDescription {
            target: culprit_model::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MYSQL,
                database,
                "fixture.invalid",
                3306,
                None,
            )
            .into(),
            source: MYSQL_DIGEST_CAPTURE.into(),
            partition: SourcePartition::Target,
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::StatementCounters,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::observed(MYSQL_DIGEST_SOURCE.into(), 1, complete)],
            }),
        };
        (description, records)
    })
    .collect()
}

/// Distributed statement points retain one observed node and every native query-population dimension.
pub fn node_statement_work_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let node_a = "0123456789abcdef0123456789abcdef";
    let node_b = "fedcba9876543210fedcba9876543210";
    [
        (
            node_a,
            "native-process-a",
            vec![("10", true, Some(9_007_199_254_740_993)), ("11", true, Some(0)), ("10", false, None)],
            true,
        ),
        (node_b, "native-process-b", vec![("10", true, Some(u64::MAX))], true),
        (node_a, "native-process-a", vec![("10", true, Some(7))], false),
    ]
    .into_iter()
    .map(|(node, epoch, populations, complete)| {
        let rows = populations
            .into_iter()
            .enumerate()
            .map(|(ordinal, (user, toplevel, written))| {
                let mut totals = vec![metric(RuntimeMetricKey::Executions, RuntimeMetricUnit::Count, 17)];
                if let Some(written) = written {
                    totals.push(metric(
                        RuntimeMetricKey::TemporaryBlocksRead,
                        RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                        0,
                    ));
                    totals.push(metric(
                        RuntimeMetricKey::TemporaryBlocksWritten,
                        RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                        written,
                    ));
                    totals.push(StatementCounter {
                        key: RuntimeMetricKey::TemporaryReadTime,
                        unit: RuntimeMetricUnit::Milliseconds,
                        total: MeasurementValue::Real(0.0),
                    });
                }
                let sample = StatementCounterSample {
                    member: culprit_yugabyte_knowledge::statements::node_member(node),
                    identity: NativeQueryIdentity {
                        query_id: "-42".into(),
                        qualifiers: [
                            ("database_oid".into(), "16384".into()),
                            ("userid".into(), user.into()),
                            ("node".into(), node.into()),
                            ("toplevel".into(), toplevel.to_string()),
                        ]
                        .into(),
                    },
                    scope: culprit_model::MeasurementScope::Node,
                    observed_at: culprit_model::UtcInstant::try_from(format!(
                        "2020-01-01T12:00:00.{}00000000Z",
                        ordinal + 1
                    ))
                    .unwrap(),
                    reset: culprit_model::ResetMarker::Unknown,
                    totals,
                    distributions: vec![],
                };
                assert!(sample.is_valid());
                TelemetryRecord::Operational(culprit_core::Observation::sample(
                    NODE_STATEMENTS,
                    sample.key().unwrap(),
                    culprit_core::ObservationBody::StatementCounters(Box::new(sample)),
                ))
            })
            .collect::<Vec<_>>();
        let source = CollectionDescription {
            target: culprit_model::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::YUGABYTE,
                "db",
                "fixture.invalid",
                5433,
                None,
            )
            .into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(culprit_yugabyte_knowledge::statements::node_member(node).unwrap()),
                epoch: Some(epoch.into()),
            },
            source: NODE_STATEMENTS.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::StatementCounters,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                records: rows.len() as u32,
                sources: vec![StateSourceCoverage::observed(NODE_STATEMENTS.into(), rows.len() as u32, complete)],
            }),
        };
        assert!(source.partition_is_consistent());
        (source, rows)
    })
    .collect()
}

fn metric(key: RuntimeMetricKey, unit: RuntimeMetricUnit, value: u64) -> StatementCounter {
    StatementCounter { key, unit, total: MeasurementValue::count(value) }
}

fn record(source: &str, index: usize, totals: Vec<StatementCounter>) -> TelemetryRecord {
    let sample = StatementCounterSample {
        member: None,
        identity: NativeQueryIdentity {
            query_id: format!("native-query-{index}"),
            qualifiers: [("opaque-context".into(), "native-qualified-identity".into())].into(),
        },
        scope: culprit_model::MeasurementScope::Database,
        observed_at: culprit_model::UtcInstant::try_from(format!("2020-01-01T12:00:00.{}00000000Z", index + 1))
            .unwrap(),
        reset: if index == 0 {
            culprit_model::ResetMarker::Unknown
        } else {
            culprit_model::ResetMarker::At("2020-01-01T10:00:00Z".into())
        },
        totals,
        distributions: vec![],
    };
    assert!(sample.is_valid());
    TelemetryRecord::Operational(culprit_core::Observation::sample(
        source,
        sample.key().unwrap(),
        culprit_core::ObservationBody::StatementCounters(Box::new(sample)),
    ))
}
