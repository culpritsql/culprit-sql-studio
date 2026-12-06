use super::{
    CollectionDescription, CollectionStop, CollectionTarget, NativeIdentity, Observation, ObservationBody, Recovery,
    SnapshotDataset, SourceContinuity, SourceObservation, SourcePartition, StateSnapshotDescription,
    StateSourceCoverage, StatementRuntimeDistribution, TelemetryRecord, digest,
};
use crate::telemetry::MysqlDataset;
use crate::{
    DistributionPopulation, RuntimeDistribution, RuntimeDistributionOrigin, RuntimeDuration, RuntimeHistogramBucket,
    RuntimeQuantile,
};
use culprit_model::{EngineId, MeasurementScope, ResetMarker};

/// Independent native populations have different clocks/count qualification; no runtime or SQL row is invented.
pub fn runtime_distribution_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let histogram = RuntimeDistribution::native_histogram(
        "native-histogram",
        vec![
            RuntimeHistogramBucket {
                lower: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(0) },
                upper: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(2000000000) },
                samples: culprit_model::Counter::new(970),
            },
            RuntimeHistogramBucket {
                lower: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(500000000000) },
                upper: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(18446744073709551615) },
                samples: culprit_model::Counter::new(30),
            },
        ],
    );
    let summary = RuntimeDistribution {
        source: "native-summary".into(),
        origin: RuntimeDistributionOrigin::StatementSummary,
        population: DistributionPopulation::NativeCounters { sample_count: None },
        p50: None,
        p95: Some(RuntimeQuantile::HistogramUpperBound {
            lower: None,
            upper: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(9007199254740993) },
        }),
        p99: Some(RuntimeQuantile::HistogramUpperBound {
            lower: None,
            upper: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(18446744073709551615) },
        }),
        histogram: vec![],
        issue: None,
    };
    let retained = RuntimeDistribution {
        source: "retained-native-runs".into(),
        origin: RuntimeDistributionOrigin::CapturedRuns,
        population: DistributionPopulation::CapturedSamples {
            sample_count: culprit_model::Counter::new(9007199254740993),
        },
        p50: Some(RuntimeQuantile::sample(1.0)),
        p95: Some(RuntimeQuantile::sample(3.0)),
        p99: Some(RuntimeQuantile::sample(4.0)),
        histogram: vec![],
        issue: None,
    };
    vec![
        frame(
            crate::engine_ids::MYSQL,
            vec![point(summary, "2020-01-01T12:00:00.100000000Z"), point(histogram, "2020-01-01T12:00:00.200000000Z")],
            vec![
                StateSourceCoverage::observed("native-summary".into(), 1, false),
                StateSourceCoverage::observed("native-histogram".into(), 1, false),
            ],
        ),
        frame(
            crate::engine_ids::MYSQL,
            vec![point(retained, "2020-01-01T12:00:00.300000000Z")],
            vec![
                StateSourceCoverage::collected("retained-native-runs".into(), 1),
                StateSourceCoverage::unavailable(
                    "native-histogram".into(),
                    culprit_model::ErrorCode::PermissionDenied,
                    None,
                ),
            ],
        ),
        frame(crate::engine_ids::MYSQL, vec![], vec![StateSourceCoverage::collected("native-histogram".into(), 0)]),
        frame(
            crate::engine_ids::MYSQL,
            vec![],
            vec![StateSourceCoverage::unavailable(
                "native-histogram".into(),
                culprit_model::ErrorCode::PermissionDenied,
                None,
            )],
        ),
    ]
}

fn point(distribution: RuntimeDistribution, observed_at: &str) -> TelemetryRecord {
    let point = StatementRuntimeDistribution {
        identity: NativeIdentity::new("opaque-digest").qualified("native-context", "source-owned-database"),
        scope: MeasurementScope::Database,
        observed_at: observed_at.into(),
        reset: ResetMarker::Unknown,
        distribution,
    };
    assert!(point.is_valid());
    TelemetryRecord::Operational(crate::Observation::sample(
        point.distribution.source.clone(),
        point.key().unwrap(),
        crate::ObservationBody::RuntimeDistribution(Box::new(point)),
    ))
}

fn frame(
    engine: EngineId,
    rows: Vec<TelemetryRecord>,
    sources: Vec<StateSourceCoverage>,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    (
        CollectionDescription {
            partition: crate::telemetry::SourcePartition::Target,
            target: culprit_model::DatabaseIdentity::server(engine, "db", "fixture.invalid", 3306, None).into(),
            source: "runtime-populations".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions),
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                records: rows.len() as u32,
                sources,
            }),
        },
        rows,
    )
}

#[cfg(test)]
mod tests {
    use super::{
        CollectionDescription, CollectionStop, CollectionTarget, DistributionPopulation, EngineId, MeasurementScope,
        NativeIdentity, Observation, ObservationBody, Recovery, ResetMarker, RuntimeDistribution,
        RuntimeDistributionOrigin, RuntimeDuration, RuntimeHistogramBucket, RuntimeQuantile, SnapshotDataset,
        SourceContinuity, SourceObservation, SourcePartition, StateSnapshotDescription, StateSourceCoverage,
        StatementRuntimeDistribution, TelemetryRecord, digest, frame, point, runtime_distribution_evidence_cases,
    };

    #[test]
    fn runtime_distribution_headers_require_the_dataset_owner_even_without_rows() {
        let cases = runtime_distribution_evidence_cases();
        assert_eq!(cases[1].1.len(), 1);
        assert!(cases[2].1.is_empty());
        let schema = digest(b"schema");
        let mysql = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MYSQL]).unwrap();
        let postgres = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        let full = culprit_portable_roster::builtin_roster();
        for (source, records) in &cases[1..3] {
            let mut foreign = source.clone();
            let CollectionTarget::Database(database) = &mut foreign.target else { unreachable!() };
            database.engine = crate::engine_ids::POSTGRES;
            for (owned, other) in [(&mysql, &postgres), (&full, &full)] {
                Recovery::try_capture_in(
                    "fixture:distributions",
                    &schema,
                    source.clone(),
                    records.clone(),
                    7,
                    owned.require(&crate::engine_ids::MYSQL).unwrap(),
                )
                .unwrap();
                let refusal = Recovery::try_capture_in(
                    "fixture:distributions",
                    &schema,
                    foreign.clone(),
                    records.clone(),
                    7,
                    other.require(&crate::engine_ids::POSTGRES).unwrap(),
                )
                .err()
                .expect("the MySQL dataset cannot belong to a PostgreSQL capture");
                assert_eq!(
                    refusal.detail,
                    Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
                );
                assert_eq!(
                    refusal.diagnostic().and_then(|diagnostic| diagnostic.locator()),
                    Some("telemetry.export.owner_matches_capture"),
                );
            }
        }
    }
}
