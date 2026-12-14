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
    CollectionStop, DatasetFields, NativeReadContext, ObservationReadContext, captured_snapshot::OperationalSource,
};

pub struct OperationalRead<'a, Row> {
    context: NativeReadContext,
    sources: &'a [StateSourceCoverage],
    observations: Vec<&'a Row>,
    read_complete: bool,
    pool: Option<(&'a MssqlPoolCurrentAuthority, SourceState)>,
}

impl<'a, Row: ResourceSample> OperationalRead<'a, Row> {
    pub fn bind<S: OperationalSource<Row>>(
        source: &'a S,
        authority: Option<&'a MssqlPoolCurrentAuthority>,
        rows: impl IntoIterator<Item = &'a Row>,
        read_complete: bool,
    ) -> Result<Self>
    where
        S::NativeDataset: From<MssqlDataset> + PartialEq,
    {
        let header = source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
        let context = source.operational_context()?;
        if header.dataset != DatasetFields::Operational || context.target.engine() != crate::ID {
            return Err(locate_error!(invalid()));
        }
        let pool = authority
            .filter(|scope| scope.native.is_some())
            .map(|authority| {
                if !authority.matches_context(&context) || authority.operational_population(header).is_none() {
                    return Err(locate_error!(invalid()));
                }
                Ok((authority, header.coverage_state()?))
            })
            .transpose()?;

        // The same admission as a captured read checks every source, including
        // native pool membership. Keep only the borrowed rows admitted by it.
        let mut observations = Vec::new();
        source.validate_population(rows.into_iter().inspect(|row| observations.push(*row)), read_complete)?;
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

    fn rows(&self, source: &'static str) -> impl Iterator<Item = &'a Row> + '_ {
        self.observations.iter().copied().filter(move |row| row.sample_identity().source.as_str() == source)
    }
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
