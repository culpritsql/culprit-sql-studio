//! An original's scope decides which identities, clocks and populations can authorize its rows.
use super::{
    PerformanceCounterPopulation, PerformanceCounterReport, append_owner_limitation, append_pool_scope_limitation,
    captured_source_outcome, invalid, render_samples,
};
use crate::{
    dataset::MssqlDataset,
    facts::snapshot::FactIn,
    resources::{
        performance::{
            DatabaseCounterRead, MssqlResourceGovernorCounterSet, PROFILE, database::lent_read,
            resource_governor_candidate,
        },
        pool::{MssqlPoolCurrentAuthority, is_mssql_pool_shared_target, lent_authority},
    },
};
use culprit_model::{ObservationBounds, Result, StateSourceCoverage, locate_error, native_counters::NativeCounterSet};
use culprit_protocol::{
    CollectionBudget, DatasetFields, NativeReadContext, ObservationReadContext,
    own_rows::{HostRow, SharedBody},
    saved_report::{OwnRead, ReadBody, ReadRow},
};

/// The counters of one capture, whether it reached the server, its pool or one database. The report is about this source
/// only.
pub fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<PerformanceCounterReport> {
    let database;
    let original = if read.dataset == DatasetFields::Native(MssqlDataset::DatabasePerformanceCounters) {
        database = lent_read(read).map_err(|_| locate_error!(invalid()))?;
        CapturedCounters::Database(&database)
    } else if read.dataset == DatasetFields::Operational {
        match lent_authority(read)? {
            Some(authority) => CapturedCounters::Pool { context: &read.context, authority },
            None => CapturedCounters::Server(&read.context),
        }
    } else {
        return Err(locate_error!(invalid()));
    };
    let [coverage] = read.sources[..] else { return Err(locate_error!(invalid())) };
    original.explain(coverage, read.rows.iter().map(counter_set), read.is_complete())
}

/// A row of this source holds counters. Any other row makes the capture invalid.
pub fn counter_set<'a, Fact>(row: &ReadRow<'a, Fact>) -> Result<&'a NativeCounterSet> {
    match row.body {
        ReadBody::Shared(SharedBody::Counters(sample)) => Ok(sample),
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
        coverage: &StateSourceCoverage,
        observations: impl ExactSizeIterator<Item = Result<&'a NativeCounterSet>>,
        read_complete: bool,
    ) -> Result<PerformanceCounterReport> {
        let profile = &PROFILE;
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
