//! An ordinary scan retains the aggregate, scheduler and process populations independently.
//! Keep a missing or withheld population local to its detail section.
use super::{InstanceResourceRead, InstanceResourceReport, ProcessCpuReport, SchedulerReport, process_cpu, schedulers};
use crate::resources::{
    instance::INSTANCE_RESOURCES_SOURCE,
    processor::{PROCESSOR_TOPOLOGY_SOURCE, process_cpu_candidate},
    schedulers::scheduler_candidate,
};
use culprit_model::{EngineId, Result, SourceOutcome, locate_error, native_counters::NativeCounterSet};
use culprit_protocol::CollectionStop;

pub struct InstanceSnapshot<'a> {
    pub engine: &'a EngineId,
    pub aggregate: Option<&'a InstanceResourceRead>,
    pub counters: &'a [NativeCounterSet],
    pub sources: &'a [SourceOutcome],
}

impl InstanceSnapshot<'_> {
    pub fn explain(&self) -> Result<Option<InstanceResourceReport>> {
        let cpu = self.process_cpu().unwrap_or_else(|_| Some(process_cpu::invalid_report()));
        let schedulers = self.schedulers().unwrap_or_else(|_| Some(schedulers::invalid_report()));
        if let Some(read) = self.aggregate {
            let mut report = super::explain(read)?;
            report.process_cpu = cpu.map(Box::new);
            report.schedulers = schedulers.map(Box::new);
            return Ok(Some(report));
        }
        let source = self.source(INSTANCE_RESOURCES_SOURCE);
        if source.is_none() && cpu.is_none() && schedulers.is_none() {
            return Ok(None);
        }
        Ok(Some(super::unavailable_snapshot(source.map(|source| source.state), cpu, schedulers)))
    }

    fn source(&self, name: &str) -> Option<&SourceOutcome> {
        self.sources.iter().find(|source| source.source == name)
    }

    fn process_cpu(&self) -> Result<Option<ProcessCpuReport>> {
        let samples = self.counters.iter().filter(|sample| process_cpu_candidate(sample)).collect::<Vec<_>>();
        let source = self.source(PROCESSOR_TOPOLOGY_SOURCE);
        if samples.is_empty() && (source.is_none() || self.engine != &crate::ID) {
            return Ok(None);
        }
        if self.engine != &crate::ID {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        process_cpu::explain_snapshot_samples(&samples, source).map(Some)
    }

    /// The strict scheduler read refuses unusable samples. The composed report records that
    /// refusal alongside any independently measured instance point.
    pub fn schedulers(&self) -> Result<Option<SchedulerReport>> {
        let samples = self.counters.iter().filter(|sample| scheduler_candidate(sample)).collect::<Vec<_>>();
        let source = self.source(crate::read_sources::resources::SCHEDULERS.id);
        if samples.is_empty() && source.is_none() {
            return Ok(None);
        }
        if self.engine != &crate::ID {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        schedulers::explain_snapshot_samples(&samples, source).map(Some)
    }
}
