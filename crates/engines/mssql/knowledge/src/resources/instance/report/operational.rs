//! A server report can show one native point from a larger read. Account for
//! every declared population before selecting the independently timed parts.
use super::{InstanceResourceRead, InstanceResourceReport, ProcessCpuReport, SchedulerReport, process_cpu, schedulers};
use crate::{
    read_sources::resources::SCHEDULERS,
    resources::{
        instance::INSTANCE_RESOURCES_SOURCE,
        pool::MssqlPoolCurrentAuthority,
        processor::PROCESSOR_TOPOLOGY_SOURCE,
        sample::{ResourcePoint, ResourceSample},
    },
};
use culprit_model::{Error, Result, SourceState, StateSourceCoverage, locate_error};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{
    CollectionStop, DatasetFields, NativeReadContext, ObservationReadContext, StateSnapshotDescription,
    captured_snapshot::population,
};

pub struct OperationalRead<'source, 'rows, Row> {
    context: NativeReadContext,
    sources: &'source [StateSourceCoverage],
    observations: Vec<&'rows Row>,
    read_complete: bool,
    pool: Option<(&'source MssqlPoolCurrentAuthority, SourceState)>,
}

impl<'source, 'rows, Row: ResourceSample> OperationalRead<'source, 'rows, Row> {
    pub fn bind<D: From<MssqlDataset> + PartialEq>(
        header: &'source StateSnapshotDescription<DatasetFields<D>>,
        context: NativeReadContext,
        authority: Option<&'source MssqlPoolCurrentAuthority>,
        rows: impl IntoIterator<Item = &'rows Row>,
        read_complete: bool,
    ) -> Result<Self> {
        if header.dataset != DatasetFields::Operational
            || !header.is_valid()
            || !context.is_valid()
            || context.target.engine() != crate::ID
            || header.observed_from != context.observed_from
            || header.observed_until != context.observed_until
        {
            return Err(locate_error!(invalid()));
        }
        let mut observations = Vec::new();
        // Both admission paths stop at the first unclaimed or excess position.
        let rows = rows.into_iter().inspect(|row| observations.push(*row));
        let pool = if let Some(pool) = authority.filter(|scope| scope.native.is_some()) {
            if !pool.matches_context(&context)
                || !pool
                    .operational_population(header)
                    .is_some_and(|population| population.accepts_read(rows, read_complete))
            {
                return Err(locate_error!(invalid()));
            }
            Some((pool, header.coverage_state()?))
        } else {
            let keys = rows.map(|row| {
                if !row.is_valid() {
                    return Err(locate_error!(invalid()));
                }
                let identity = row.sample_identity();
                Ok((identity.source.as_str(), identity.key))
            });
            population::validate(&header.sources, read_complete, keys, None).map_err(|_| locate_error!(invalid()))?;
            None
        };
        Ok(Self { context, sources: &header.sources, observations, read_complete, pool })
    }

    pub fn explain(&self) -> Result<InstanceResourceReport> {
        let mut report = match self.pool {
            Some((_, state)) => super::pool_operational(self.context.clone(), state, self.read_complete),
            None => super::explain(&self.aggregate()?)?,
        };
        report.process_cpu = self.process_cpu()?.map(Box::new);
        report.schedulers = self.schedulers()?.map(Box::new);
        Ok(report)
    }

    pub fn aggregate(&self) -> Result<InstanceResourceRead> {
        let source = self.coverage(INSTANCE_RESOURCES_SOURCE).ok_or_else(|| locate_error!(invalid()))?;
        let mut selected = self.rows(INSTANCE_RESOURCES_SOURCE);
        let observation = match selected.next() {
            Some(row) => {
                let Some(ResourcePoint::Instance(point)) = row.resource_point() else {
                    return Err(locate_error!(invalid()));
                };
                Some(Box::new(point.clone()))
            }
            None => None,
        };
        let read = InstanceResourceRead {
            context: ObservationReadContext::Native { context: Box::new(self.context.clone()) },
            source: source.clone(),
            observation,
            read_complete: self.read_complete,
        };
        if selected.next().is_some() || !read.is_valid() {
            return Err(locate_error!(invalid()));
        }
        Ok(read)
    }

    pub fn process_cpu(&self) -> Result<Option<ProcessCpuReport>> {
        let Some(coverage) = self.coverage(PROCESSOR_TOPOLOGY_SOURCE) else { return Ok(None) };
        let rows = self.rows(PROCESSOR_TOPOLOGY_SOURCE).map(ResourceSample::cpu_profile_row);
        process_cpu::explain_source_rows(self.context.clone(), coverage, rows, self.read_complete).map(Some)
    }

    pub fn schedulers(&self) -> Result<Option<SchedulerReport>> {
        let Some(coverage) = self.coverage(SCHEDULERS.id) else { return Ok(None) };
        let samples = self
            .rows(SCHEDULERS.id)
            .map(ResourceSample::counter_set)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| locate_error!(invalid()))?;
        schedulers::explain_source_samples(
            self.context.clone(),
            coverage,
            &samples,
            self.read_complete,
            self.pool.map(|(authority, _)| authority),
        )
        .map(Some)
    }

    fn coverage(&self, source: &str) -> Option<&StateSourceCoverage> {
        self.sources.iter().find(|coverage| coverage.source == source)
    }

    fn rows(&self, source: &'static str) -> impl Iterator<Item = &'rows Row> + '_ {
        self.observations.iter().copied().filter(move |row| row.sample_identity().source.as_str() == source)
    }
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
