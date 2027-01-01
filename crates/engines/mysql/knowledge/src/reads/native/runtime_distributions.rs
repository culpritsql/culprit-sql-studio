//! Keep each native read's quantile population independent, including exact picosecond bounds and bucket counts.
//! Histogram resets are independent and digest-summary truncation also removes its histogram. Neither a native
//! statement clock nor retained positive bins establishes an atomic or continuous execution population.
//! https://dev.mysql.com/doc/refman/8.4/en/performance-schema-statement-histogram-summary-tables.html
use crate::names::Names;
use crate::workload::{HistogramRow, SummaryRow};
use crate::{reads::session::QueryRead, reads::session::Rec};
use culprit_model::workload::{
    DistributionPopulation, MAX_RUNTIME_HISTOGRAM_BUCKETS, RuntimeDistribution, RuntimeDistributionIssue,
    RuntimeDistributionOrigin, RuntimeDuration, RuntimeHistogramBucket, RuntimeQuantile,
};
use culprit_model::{Counter, NativeIdentity, Result, UtcInstant, error_detail::CollectionStop, time::canonical_time};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::workload::{HISTOGRAM, MAX_DIGESTS, MAX_TOTAL_BINS, SUMMARY, native_digest};

pub fn summary(row: &Rec) -> Option<RuntimeDistribution> {
    let mut issue = None;
    let mut bound = |field: &str| {
        if !row.has_column(field) {
            return None;
        }
        match row.unsigned(field) {
            Ok(value) => value.map(|value| RuntimeQuantile::HistogramUpperBound {
                lower: None,
                upper: RuntimeDuration::Picoseconds { value: Counter::new(value) },
            }),
            Err(_) => {
                issue = Some(RuntimeDistributionIssue::InvalidNativeValues);
                None
            }
        }
    };
    let (p95, p99) = (bound("quantile_95"), bound("quantile_99"));
    if p95.is_none() && p99.is_none() && issue.is_none() {
        return None;
    }
    let mut observed = RuntimeDistribution {
        source: SUMMARY.into(),
        origin: RuntimeDistributionOrigin::StatementSummary,
        population: DistributionPopulation::NativeCounters { sample_count: None },
        p50: None,
        p95,
        p99,
        histogram: Vec::new(),
        issue,
    };
    if !observed.is_valid() {
        observed.issue = Some(RuntimeDistributionIssue::InconsistentPopulation);
    }
    Some(observed)
}

pub fn retained_summary(row: &Rec, database: &str) -> Result<SummaryRow> {
    let identity = identity(row, database)?;
    let p95 = row.unsigned("quantile_95");
    let p99 = row.unsigned("quantile_99");
    Ok(SummaryRow {
        schema: database.into(),
        digest: identity.id,
        observed_at: UtcInstant::parse(&super::text(row, "observed_at")?)?,
        invalid_native_values: p95.is_err() || p99.is_err(),
        p95_ps: p95.ok().flatten().map(Counter::new),
        p99_ps: p99.ok().flatten().map(Counter::new),
    })
}

fn histogram_row(row: &Rec) -> Result<HistogramRow> {
    Ok(HistogramRow {
        schema: super::text(row, "schema_name")?,
        digest: super::text(row, "digest")?,
        observed_at: UtcInstant::parse(&super::text(row, "observed_at")?)?,
        low_ps: Counter::new(super::integer(row, "low_ps")?),
        high_ps: Counter::new(super::integer(row, "high_ps")?),
        runs: Counter::new(super::integer(row, "runs")?),
    })
}

fn bucket(row: &Rec) -> Result<RuntimeHistogramBucket> {
    Ok(RuntimeHistogramBucket {
        lower: RuntimeDuration::Picoseconds { value: Counter::new(crate::reads::native::integer(row, "low_ps")?) },
        upper: RuntimeDuration::Picoseconds { value: Counter::new(crate::reads::native::integer(row, "high_ps")?) },
        samples: Counter::new(crate::reads::native::integer(row, "runs")?),
    })
}

pub fn histograms(rows: &[Rec], requested: &[String]) -> BTreeMap<String, RuntimeDistribution> {
    let mut buckets: BTreeMap<_, Vec<RuntimeHistogramBucket>> =
        requested.iter().map(|id| (id.clone(), Vec::new())).collect();
    let mut invalid = BTreeSet::new();
    for row in rows {
        let Ok(Some(id)) = row.native_text("digest") else {
            return unavailable(requested, RuntimeDistributionIssue::InvalidNativeValues);
        };
        let Some(population) = buckets.get_mut(&id) else {
            return unavailable(requested, RuntimeDistributionIssue::InvalidNativeValues);
        };
        if population.len() >= MAX_RUNTIME_HISTOGRAM_BUCKETS {
            invalid.insert(id);
            continue;
        }
        match bucket(row) {
            Ok(value) => population.push(value),
            Err(_) => {
                invalid.insert(id);
            }
        }
    }
    buckets
        .into_iter()
        .map(|(id, buckets)| {
            let mut observed = RuntimeDistribution::native_histogram(HISTOGRAM, buckets);
            if invalid.contains(&id) {
                observed.issue = Some(RuntimeDistributionIssue::InvalidNativeValues);
                observed.p50 = None;
                observed.p95 = None;
                observed.p99 = None;
            }
            (id, observed)
        })
        .collect()
}

pub fn unavailable(requested: &[String], issue: RuntimeDistributionIssue) -> BTreeMap<String, RuntimeDistribution> {
    requested
        .iter()
        .map(|id| {
            (id.clone(), RuntimeDistribution::unavailable(HISTOGRAM, RuntimeDistributionOrigin::NativeHistogram, issue))
        })
        .collect()
}

pub struct HistogramObservation {
    pub digest: String,
    pub observed_at: String,
    pub distribution: RuntimeDistribution,
}

/// The same native statement and decoder serve scans and scheduled collection. The cap bounds returned rows;
/// it does not prove the cost of iterating a Performance Schema container under production concurrency.
pub async fn read_histograms<R: QueryRead>(
    reader: &mut R,
    names: Names<'_>,
    digests: &[String],
    max_bins: usize,
) -> Result<Vec<HistogramObservation>> {
    let database = names.database;
    if digests.is_empty() {
        return Ok(Vec::new());
    }
    let sql = crate::workload::histogram_query(digests, max_bins)?;
    let mut parameters = vec![crate::reads::session::Value::from(names.of_statements()?)];
    parameters.extend(digests.iter().map(|digest| crate::reads::session::Value::from(digest.as_str())));
    let mut rows = reader.read(&sql, parameters, max_bins + 1).await?;
    names.as_in_the_catalog(&mut rows, &["schema_name"])?;
    if rows.len() > max_bins {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut clocks = BTreeMap::new();
    let mut population_sizes = BTreeMap::<String, usize>::new();
    for row in &rows {
        if super::text(row, "schema_name")? != database {
            return Err(super::invalid());
        }
        let digest = super::text(row, "digest")?;
        *population_sizes.entry(digest.clone()).or_default() += 1;
        let at = super::text(row, "observed_at")?;
        if canonical_time(&at).is_err() || clocks.insert(digest, at.clone()).is_some_and(|previous| previous != at) {
            return Err(super::invalid());
        }
    }
    if population_sizes.values().all(|count| *count <= MAX_RUNTIME_HISTOGRAM_BUCKETS)
        && let Ok(typed) = rows.iter().map(histogram_row).collect::<Result<Vec<_>>>()
        && typed.iter().all(|row| row.valid_for(database))
    {
        let points = crate::workload::histogram_observations(&typed, database, digests, max_bins)?;
        return Ok(points
            .into_iter()
            .map(|point| HistogramObservation {
                digest: point.digest,
                observed_at: point.observed_at.into(),
                distribution: point.distribution,
            })
            .collect());
    }

    let decoded = histograms(&rows, digests);
    clocks
        .into_iter()
        .map(|(digest, observed_at)| {
            let distribution = decoded.get(&digest).ok_or_else(super::invalid)?.clone();
            Ok(HistogramObservation { digest, observed_at, distribution: valid_observation(distribution) })
        })
        .collect()
}

pub async fn read_summary<R: QueryRead>(
    reader: &mut R,
    names: Names<'_>,
    columns: &BTreeSet<String>,
    max_digests: usize,
) -> Result<Vec<Rec>> {
    let sql = crate::workload::summary_query(columns, max_digests)?;
    let parameters = vec![crate::reads::session::Value::from(names.of_statements()?)];
    let mut rows = reader.read(&sql, parameters, max_digests + 1).await?;
    names.as_in_the_catalog(&mut rows, &["schema_name"])?;
    Ok(rows)
}

pub fn identity(row: &Rec, database: &str) -> Result<NativeIdentity> {
    if super::text(row, "schema_name")? != database {
        return Err(super::invalid());
    }
    let digest = super::text(row, "digest")?;
    if !native_digest(&digest) {
        return Err(super::invalid());
    }
    Ok(NativeIdentity::new(digest).qualified("schema", database))
}

pub fn valid_observation(distribution: RuntimeDistribution) -> RuntimeDistribution {
    if distribution.is_valid() {
        distribution
    } else {
        RuntimeDistribution::unavailable(
            &distribution.source,
            distribution.origin,
            distribution.issue.unwrap_or(RuntimeDistributionIssue::InvalidNativeValues),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::session::Value;
    fn row(low: u64, high: u64, samples: u64) -> Rec {
        Rec::from_values(vec![
            ("digest", Value::from("query")),
            ("low_ps", Value::UInt(low)),
            ("high_ps", Value::UInt(high)),
            ("runs", Value::UInt(samples)),
        ])
    }

    fn timed_row(digest: &str, schema: &str, observed_at: &str, low: u64, high: u64, samples: u64) -> Rec {
        Rec::from_values(vec![
            ("digest", digest.into()),
            ("schema_name", schema.into()),
            ("observed_at", observed_at.into()),
            ("low_ps", low.into()),
            ("high_ps", high.into()),
            ("runs", samples.into()),
        ])
    }

    #[test]
    fn the_shared_native_reader_preserves_its_own_clock_exact_bounds_and_parameterized_scope() {
        crate::reads::testing::complete(async {
            let digest = "0123456789abcdef0123456789abcdef";
            let at = "2020-01-01T12:00:00.123456Z";
            let mut reader = crate::reads::testing::Read::with(vec![Ok(vec![timed_row(
                digest,
                "db",
                at,
                0,
                u64::MAX,
                9_007_199_254_740_993,
            )])]);
            let points = read_histograms(
                &mut reader,
                crate::names::stored(crate::reads::Flavor::Mysql, "db"),
                &[digest.into()],
                512,
            )
            .await
            .unwrap();
            assert_eq!(points.len(), 1);
            assert_eq!(points[0].observed_at, at);
            assert_eq!(points[0].distribution.histogram[0].samples.get(), 9_007_199_254_740_993);
            let (sql, parameters, limit) = &reader.queries[0];
            assert!(sql.contains("UTC_TIMESTAMP(6)") && sql.contains("LIMIT 513"));
            assert!(!sql.contains(digest));
            assert_eq!(parameters, &vec![Value::from("db"), Value::from(digest)]);
            assert_eq!(*limit, 513);
        });
    }

    #[test]
    fn native_row_excess_scope_mismatch_and_inconsistent_clocks_cannot_create_a_population() {
        crate::reads::testing::complete(async {
            let digest = "0123456789abcdef0123456789abcdef";
            for shape in ["rows", "schema", "clock", "digest"] {
                let mut rows = vec![timed_row(digest, "db", "2020-01-01T12:00:00.1Z", 0, 1, 1)];
                match shape {
                    "rows" => rows.push(timed_row(digest, "db", "2020-01-01T12:00:00.1Z", 1, 2, 1)),
                    "schema" => rows = vec![timed_row(digest, "other-db", "2020-01-01T12:00:00.1Z", 0, 1, 1)],
                    "clock" => rows.push(timed_row(digest, "db", "2020-01-01T12:00:00.2Z", 1, 2, 1)),
                    "digest" => {
                        rows =
                            vec![timed_row("abcdef0123456789abcdef0123456789", "db", "2020-01-01T12:00:00.1Z", 0, 1, 1)]
                    }
                    _ => unreachable!(),
                }
                let mut reader = crate::reads::testing::Read::with(vec![Ok(rows)]);
                assert!(
                    read_histograms(
                        &mut reader,
                        crate::names::stored(crate::reads::Flavor::Mysql, "db"),
                        &[digest.into()],
                        if shape == "rows" { 1 } else { 512 }
                    )
                    .await
                    .is_err(),
                    "{shape}"
                );
                assert_eq!(reader.queries.len(), 1);
            }
        });
    }

    #[test]
    fn an_empty_native_read_does_not_invent_a_clock_or_a_zero_count_population() {
        crate::reads::testing::complete(async {
            let digest = "0123456789abcdef0123456789abcdef";
            let mut reader = crate::reads::testing::Read::with(vec![Ok(vec![])]);
            assert!(
                read_histograms(
                    &mut reader,
                    crate::names::stored(crate::reads::Flavor::Mysql, "db"),
                    &[digest.into()],
                    512
                )
                .await
                .unwrap()
                .is_empty()
            );
        });
    }
    #[test]
    fn summary_high_estimates_remain_unqualified_and_keep_native_integer_units() {
        let observed = summary(&Rec::from_values(vec![
            ("quantile_95", Value::UInt(9_007_199_254_740_993)),
            ("quantile_99", Value::UInt(u64::MAX)),
        ]))
        .unwrap();
        assert!(observed.is_usable());
        assert_eq!(observed.population.sample_count(), None);
        assert_eq!(
            observed.p99.unwrap(),
            RuntimeQuantile::HistogramUpperBound {
                lower: None,
                upper: RuntimeDuration::Picoseconds { value: Counter::new(u64::MAX) }
            }
        );
    }
    #[test]
    fn later_native_histogram_is_its_own_population_without_replacing_summary_values() {
        let summary = summary(&Rec::from_values(vec![("quantile_99", Value::UInt(900_000_000_000))])).unwrap();
        let observed =
            histograms(&[row(0, 2_000_000_000, 980), row(500_000_000_000, 1_000_000_000_000, 20)], &["query".into()])
                .remove("query")
                .unwrap();
        assert!(observed.is_usable());
        assert_eq!(observed.population.sample_count(), Some(1_000));
        assert_eq!(observed.p99.as_ref().unwrap().upper_ms(), Some(1_000.0));
        assert_eq!(summary.p99.as_ref().unwrap().upper_ms(), Some(900.0));
        assert_eq!(observed.histogram.len(), 2);
    }
    #[test]
    fn missing_histogram_and_malformed_summary_do_not_erase_the_other_source() {
        let summary = summary(&Rec::from_values(vec![
            ("quantile_95", Value::Double(1.0)),
            ("quantile_99", Value::UInt(900_000_000_000)),
        ]))
        .unwrap();
        assert_eq!(summary.issue, Some(RuntimeDistributionIssue::InvalidNativeValues));
        assert!(!summary.is_usable());
        assert_eq!(summary.p99.as_ref().unwrap().upper_ms(), Some(900.0));
        let missing = unavailable(&["query".into()], RuntimeDistributionIssue::ReadUnavailable);
        assert_eq!(missing["query"].issue, Some(RuntimeDistributionIssue::ReadUnavailable));
        let good = histograms(&[row(0, 2_000_000_000, 100)], &["query".into()]);
        assert!(good["query"].is_usable());
    }
    #[test]
    fn duplicate_overlapping_wrong_digest_and_noninteger_rows_are_unusable() {
        let id = ["query".into()];
        assert!(!histograms(&[row(0, 10, 50), row(0, 10, 50)], &id)["query"].is_usable());
        assert!(!histograms(&[Rec::from_values(vec![("digest", Value::from("foreign"))])], &id)["query"].is_usable());
        assert!(
            !histograms(
                &[Rec::from_values(vec![
                    ("digest", Value::from("query")),
                    ("low_ps", Value::UInt(0)),
                    ("high_ps", Value::UInt(10)),
                    ("runs", Value::Double(100.0))
                ])],
                &id
            )["query"]
                .is_usable()
        );
    }
}
