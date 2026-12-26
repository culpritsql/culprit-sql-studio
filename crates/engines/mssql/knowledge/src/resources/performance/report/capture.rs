//! An original's scope decides which identities, clocks and populations can authorize its rows.
use super::{
    PerformanceCounterPopulation, PerformanceCounterReport, append_historical_limitation, append_owner_limitation,
    append_pool_scope_limitation, captured_source_outcome, invalid, render_samples,
};
use crate::{
    dataset::MssqlDataset,
    facts::snapshot::OwnSource,
    read_sources::resources::PERFORMANCE_COUNTERS,
    resources::{
        performance::{
            DatabaseCounterRead, MssqlResourceGovernorCounterSet, profile_for_owner, recorded_read,
            resource_governor_candidate,
        },
        pool::{MssqlPoolCurrentAuthority, is_mssql_pool_shared_target, recorded_authority},
    },
};
use culprit_model::{
    ObservationBounds, Result, StateSourceCoverage, engine_access::EngineAccess, locate_error,
    native_counters::NativeCounterSet, profile::Profile,
};
use culprit_protocol::{
    CollectionBudget, DatasetFields, NativeReadContext, ObservationReadContext,
    captured_snapshot::CapturedSnapshotRead,
    own_rows::{SharedBody, StoredRow},
};

/// The counters of one capture, whether it reached the server, its pool or one database.
pub fn explain_source<Source: OwnSource>(
    source: &Source,
    coverage: &StateSourceCoverage,
    observations: &[&Source::Row],
    read_complete: bool,
    engine: EngineAccess,
) -> Result<PerformanceCounterReport> {
    engine.require_owner(source.target_partition().0.engine())?;
    let context = source.operational_context().map_err(|_| locate_error!(invalid()))?;
    let snapshot = source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    // A complete warehouse read may still describe a partial original source.
    if !snapshot.sources.contains(coverage) {
        return Err(locate_error!(invalid()));
    }
    let database;
    let original = if snapshot.dataset == DatasetFields::Native(MssqlDataset::DatabasePerformanceCounters.into()) {
        database = recorded_read(source).map_err(|_| locate_error!(invalid()))?;
        CapturedCounters::Database(&database)
    } else if snapshot.dataset == DatasetFields::Operational {
        match recorded_authority(source)? {
            Some(authority) => CapturedCounters::Pool { context: &context, authority },
            None => CapturedCounters::Server(&context),
        }
    } else {
        return Err(locate_error!(invalid()));
    };
    let rows = observations.iter().map(|&row| counter_set(row, coverage));
    original.explain(engine.resolved().spec(), coverage, rows, read_complete)
}

/// The counters of one database, independent of a later scan's namespace, member and clocks.
pub fn explain_database_captured<Source: OwnSource>(
    read: &CapturedSnapshotRead<Source, Source::Row>,
    engine: EngineAccess,
) -> Result<PerformanceCounterReport> {
    let of_a_database = DatasetFields::Native(MssqlDataset::DatabasePerformanceCounters.into());
    if !read.is_valid() || read.description.operational_header().is_none_or(|header| header.dataset != of_a_database) {
        return Err(locate_error!(invalid()));
    }
    let coverage = read.source_coverage(PERFORMANCE_COUNTERS.id).ok_or_else(|| locate_error!(invalid()))?;
    let rows: Vec<_> = read.observations.iter().collect();
    let mut report = explain_source(&read.description, coverage, &rows, read.read_complete, engine)?;
    append_historical_limitation(&mut report.limitations);
    Ok(report)
}

/// A row of this source that holds counters. Any other row makes the capture invalid.
pub fn counter_set<'a>(row: &'a impl StoredRow, coverage: &StateSourceCoverage) -> Result<&'a NativeCounterSet> {
    match row.shared_body() {
        Some(SharedBody::Counters(sample)) if row.sample().source.as_str() == coverage.source && row.is_valid() => {
            Ok(sample)
        }
        _ => Err(locate_error!(invalid())),
    }
}

#[derive(Clone, Copy)]
pub enum CapturedCounters<'a> {
    Server(&'a NativeReadContext),
    Pool { context: &'a NativeReadContext, authority: &'a MssqlPoolCurrentAuthority },
    Database(&'a DatabaseCounterRead<'a>),
}

impl CapturedCounters<'_> {
    pub fn explain<'a>(
        self,
        owner: &Profile,
        coverage: &StateSourceCoverage,
        observations: impl ExactSizeIterator<Item = Result<&'a NativeCounterSet>>,
        read_complete: bool,
    ) -> Result<PerformanceCounterReport> {
        let profile = profile_for_owner(owner).ok_or_else(|| locate_error!(invalid()))?;
        let (context, population) = self.population(coverage)?;
        if !context.is_valid()
            || context.target.engine() != crate::ID
            || !profile.source_is_valid(coverage)
            || observations.len() > CollectionBudget::upper_limits().max_snapshot_rows as usize
            || observations.len() > coverage.records as usize
            || read_complete && observations.len() != coverage.records as usize
        {
            return Err(locate_error!(invalid()));
        }
        let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until)
            .ok_or_else(|| locate_error!(invalid()))?;
        let mut samples = Vec::with_capacity(observations.len());
        for observation in observations {
            let sample = observation?;
            if !self.accepts(sample, coverage)
                || profile.observed_at(sample)?.is_some_and(|at| !bounds.contains(at))
                || sample.ratios.iter().any(|ratio| ratio.observed_at.as_deref().is_some_and(|at| !bounds.contains(at)))
            {
                return Err(locate_error!(invalid()));
            }
            samples.push(sample);
        }
        let source = captured_source_outcome(coverage, read_complete)?;
        let mut report = render_samples(profile, &samples, Some(&source), Some(read_complete), population)?;
        report.context = Some(ObservationReadContext::Native { context: Box::new(context.clone()) });
        report.native_source = Some(coverage.clone());
        report.native_observations = Some(coverage.records);
        append_owner_limitation(&mut report.limitations, context.has_qualified_local_owner());
        match self {
            Self::Pool { .. } => append_pool_scope_limitation(&mut report.limitations),
            Self::Database(read) => {
                report.native_database_id = Some(read.native().id.clone());
                report.database =
                    Some(context.target.database().ok_or_else(|| locate_error!(invalid()))?.database.clone());
            }
            Self::Server(_) => {}
        }
        Ok(report)
    }

    fn population(&self, coverage: &StateSourceCoverage) -> Result<(&NativeReadContext, PerformanceCounterPopulation)> {
        match self {
            Self::Server(context) if !is_mssql_pool_shared_target(&context.target) => {
                Ok((context, PerformanceCounterPopulation::SharedServer))
            }
            Self::Pool { context, authority } if authority.native.is_some() && authority.matches_context(context) => {
                Ok((context, PerformanceCounterPopulation::SharedPool))
            }
            Self::Database(read) if read.coverage() == coverage => {
                Ok((read.context(), PerformanceCounterPopulation::SelectedDatabase))
            }
            _ => Err(locate_error!(invalid())),
        }
    }

    fn accepts(&self, sample: &NativeCounterSet, coverage: &StateSourceCoverage) -> bool {
        match self {
            Self::Server(context) => {
                !resource_governor_candidate(sample) || MssqlResourceGovernorCounterSet::fits_context(sample, context)
            }
            Self::Pool { authority, .. } => {
                authority.native.as_deref().is_some_and(|native| native.before.observed().is_some())
                    && authority.accepts_counter_set(&coverage.source, sample)
                    && (!resource_governor_candidate(sample) || MssqlResourceGovernorCounterSet::claims_pool(sample))
            }
            Self::Database(read) => {
                read.accepts(sample)
                    && (!resource_governor_candidate(sample)
                        || MssqlResourceGovernorCounterSet::fits_context(sample, read.context()))
            }
        }
    }
}
