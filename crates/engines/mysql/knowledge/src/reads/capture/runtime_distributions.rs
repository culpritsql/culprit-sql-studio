//! How long the runs of each statement took, as the server counts them by its own classes.
use crate::{
    frozen_capture::FrozenCapture,
    instance::connection_context_sql,
    own_scans::ServerAnalysis,
    read_request::A_DATABASE,
    reads::{
        Approval, Availability, AvailabilityRule, Captures, CapturesOf, DeclaredRecipe, FillsDataset, OnStandby,
        OwnRead, ReadId, Recipe, Records, Repeats, ServerFeatures,
        capture::{
            database::DatabaseQuery,
            profile::CaptureHost,
            recipes::{NOT_MEASURED, rights::INSTRUMENTS},
        },
        native::{
            self,
            metadata::{self, ConnectionContext},
            runtime_distributions::{self as distributions, HISTOGRAM, SUMMARY},
            statements,
        },
        session::QueryRead,
    },
    workload::{DIGEST_COLUMNS_QUERY, histogram_template, known_digest_columns, summary_query},
};
use culprit_model::{
    ErrorCode, MeasurementScope, NativeIdentity, ObservationBounds, ResetMarker, Result, SourceFailure,
    StateSourceCoverage,
    coverage::{SourcePart, WhyPartial},
    derived_diagnosis::EvidenceUse,
    workload::StatementRuntimeDistribution,
};
use culprit_protocol::{CollectionBudget, CollectionStop, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
use std::collections::BTreeSet;

pub struct RuntimeDistributions;

impl DeclaredRecipe for RuntimeDistributions {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.runtime-distributions"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(NOT_MEASURED),
        on_standby: OnStandby::Answers,
        rights: INSTRUMENTS,
        limit: bounded_budget,
        statements: |server| {
            let mut statements = vec![
                connection_context_sql(),
                DIGEST_COLUMNS_QUERY.into(),
                summary_query(&known_digest_columns(), distributions::MAX_DIGESTS)?,
            ];
            let server = ServerFeatures { flavor: server.flavor, version: server.version, performance_schema: true };
            if AvailabilityRule::StatementHistogram.available(server) == Availability::Available {
                statements.push(histogram_template(distributions::MAX_DIGESTS, distributions::MAX_TOTAL_BINS));
            }
            Ok(statements)
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        const DIGESTS: [&str; 2] = ["0123456789abcdef0123456789abcdef", "123456789abcdef0123456789abcdef0"];
        let half_of_them = |digest: &str, low: u64| {
            [
                ("digest", digest.into()),
                ("schema_name", "shop".into()),
                ("observed_at", "".into()),
                ("low_ps", low.into()),
                ("high_ps", (2 * low).into()),
                ("runs", 50u64.into()),
            ]
        };
        let of_both = |low: u64| DIGESTS.map(|digest| half_of_them(digest, low));
        let buckets = of_both(4_000_000_000).into_iter().chain(of_both(40_000_000_000));
        let quantiles = DIGESTS.map(|digest| {
            [
                ("digest", digest.into()),
                ("schema_name", "shop".into()),
                ("observed_at", "".into()),
                ("quantile_95", 72_443_596_007u64.into()),
                ("quantile_99", 79_432_823_472u64.into()),
            ]
        });
        vec![
            crate::reads::Recording::on("8.4.6")
                .says(" AS low_ps", buckets)
                .says(" AS observed_at,QUANTILE_95", quantiles),
        ]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "origin": "statement-summary", "p95": { "upper": { "value": "72443596007" } } })
    }
}

impl OwnRead for RuntimeDistributions {
    const SUBJECTS: &'static [RecipeSubject] = A_DATABASE;
    const SOURCES: &'static [&'static str] = &[SUMMARY, HISTOGRAM];
}

impl FillsDataset for RuntimeDistributions {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        name: "mysql-runtime-distributions",
        records: Records::Nothing,
        history: None,
    };
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Report);
}

// Seven setup phases + three parameterized identity reads (six phases) + two column reads + parameterized summary
// and histogram reads (four phases) require nineteen phases. Keep the fixed twenty-four phase envelope; native
// cancellation retains separate cleanup admission. Visibility/CPU/overflow probes do not qualify these populations.
const MAX_QUERIES: u32 = 24;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min((2 * distributions::MAX_DIGESTS) as u32),
        page_rows: requested.page_rows.min((2 * distributions::MAX_DIGESTS) as u32),
        page_bytes: requested.page_bytes.min(1024 * 1024),
        total_bytes: requested.total_bytes.min(8 * 1024 * 1024),
        max_sql_bytes: requested.max_sql_bytes.min(16 * 1024),
        statement_timeout_ms: requested.statement_timeout_ms.min(2_000),
        total_timeout_ms: requested.total_timeout_ms.min(10_000),
        ..requested.clone()
    }
}

impl DatabaseQuery for RuntimeDistributions {
    type Context = (ConnectionContext, BTreeSet<String>);
    async fn observe(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        budget: &CollectionBudget,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let before = metadata::connection_context(reader, host.target()).await?;
        before.require_performance_schema()?;
        let columns = statements::columns(reader).await?;
        if !["SCHEMA_NAME", "DIGEST"].iter().all(|column| columns.contains(*column)) {
            return Err(native::invalid());
        }
        let digest_limit = (budget.max_snapshot_rows as usize).div_ceil(2).min(distributions::MAX_DIGESTS);
        let names = before.names();
        let mut selected = distributions::read_summary(reader, names, &columns, digest_limit).await?;
        let selected_complete = selected.len() <= digest_limit;
        selected.truncate(digest_limit);
        let mut digests = BTreeSet::new();
        let mut points = Vec::new();
        for row in selected {
            let typed = distributions::retained_summary(&row, &before.database_name)?;
            if !digests.insert(typed.digest.clone()) {
                return Err(native::invalid());
            }
            if let Some(distribution) = typed.distribution() {
                points.push(StatementRuntimeDistribution {
                    identity: NativeIdentity::new(typed.digest).qualified("schema", &before.database_name),
                    scope: MeasurementScope::Database,
                    observed_at: typed.observed_at,
                    reset: ResetMarker::Unknown,
                    distribution: distributions::valid_observation(distribution),
                });
            }
        }
        let summary_supported = columns.contains("QUANTILE_95") || columns.contains("QUANTILE_99");
        let features = ServerFeatures {
            flavor: before.flavor,
            version: &before.version,
            performance_schema: before.performance_schema,
        };
        let histogram_supported = AvailabilityRule::StatementHistogram.available(features) == Availability::Available;
        let digests: Vec<_> = digests.into_iter().collect();
        let remaining = (budget.max_snapshot_rows as usize).saturating_sub(points.len());
        let histogram_digests = &digests[..digests.len().min(remaining)];
        let histogram_limited = histogram_supported && histogram_digests.len() < digests.len();
        let mut histogram_failure = None;
        if histogram_supported && !histogram_digests.is_empty() {
            match distributions::read_histograms(reader, names, histogram_digests, distributions::MAX_TOTAL_BINS).await
            {
                Ok(histograms) => {
                    for point in histograms {
                        points.push(StatementRuntimeDistribution {
                            identity: NativeIdentity::new(point.digest).qualified("schema", &before.database_name),
                            scope: MeasurementScope::Database,
                            observed_at: culprit_model::UtcInstant::parse(&point.observed_at)
                                .map_err(|_| native::invalid())?,
                            reset: ResetMarker::Unknown,
                            distribution: point.distribution,
                        });
                    }
                }
                Err(error) if error.code == ErrorCode::PermissionDenied => {
                    histogram_failure = Some(SourceFailure::of(&error, INSTRUMENTS));
                }
                Err(error) => return Err(error),
            }
        }
        let after = metadata::connection_context(reader, host.target()).await?;
        if !before.same_source(&after) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let bounds = ObservationBounds::new(&before.at, &after.at).ok_or_else(native::invalid)?;
        if points.iter().any(|point| !point.is_valid() || !bounds.contains(point.observed_at.as_str())) {
            return Err(native::invalid());
        }
        let mut sources = Vec::new();
        for (source, supported, failure) in [
            (distributions::SUMMARY, summary_supported, None),
            (distributions::HISTOGRAM, histogram_supported, histogram_failure),
        ] {
            let count = points.iter().filter(|point| point.distribution.source == source).count() as u32;
            let failure = failure.or_else(|| (!supported).then(|| ErrorCode::Unsupported.into()));
            sources.push(if let Some(failure) = failure {
                StateSourceCoverage::unavailable(source.into(), failure, None)
            } else {
                // Native containers, independent resets and monitoring-session membership are not fully qualified.
                // A bounded successful read is retained as partial evidence, never complete workload coverage.
                let is_cut = !selected_complete || histogram_limited;
                let recorded = SourcePart::Because(WhyPartial::FilteredLog);
                let part = if is_cut { SourcePart::FirstRows { of: None } } else { recorded };
                StateSourceCoverage::collected(source.into(), count).with_part(Some(part))
            });
        }
        let database = before.database.clone();
        let observed_from = before.at.clone();

        Ok((
            FrozenCapture::RuntimeDistributions {
                database,
                observed_from,
                observed_until: after.at,
                points,
                coverage: sources,
            },
            (before, columns),
        ))
    }
    async fn verify(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        before: &Self::Context,
    ) -> Result<bool> {
        let (before, columns) = before;
        let after = metadata::connection_context(reader, host.target()).await?;
        let after_columns = statements::columns(reader).await?;
        Ok(before.same_source(&after) && *columns == after_columns)
    }
}
