//! Opt-in shared metadata for a scan. Native readers also serve collection; no pressure verdict or query owner
//! follows from these values alone. Their server work must be load-qualified before any default profile enables them.
use crate::probe::Probe;
use crate::resources::instance::{INSTANCE_RESOURCES_SOURCE, InstanceResourceRead};
use crate::resources::reads::{memory_clerks, schedulers};
use crate::session::{SqlServerSession, stops_remaining_reads};
use crate::sources;
use culprit_model::coverage::{SourcePart, WhyPartial};
use culprit_model::native_counters::NativeCounterSet;
use culprit_model::{Coverage, StateSourceCoverage};
use culprit_protocol::ObservationReadContext;

use std::time::SystemTime;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

#[derive(Default)]
pub struct SharedResourceRead {
    pub counters: Option<Vec<NativeCounterSet>>,
    pub instance_resources: Option<Box<InstanceResourceRead>>,
    pub coverage: Coverage,
}

pub const MAX_ROWS_PER_SOURCE: usize = 500;
pub const MAX_QUERIES: u32 = 4; // Clerk groups, scheduler columns/rows, and supported native instance point.

pub async fn collect(sessions: &impl crate::scan::ScanSessions, probe: &Probe, requested: bool) -> SharedResourceRead {
    let mut reader = sessions.resource_counters();
    // Azure shared-view grants vary by service objective/pool. The database-only grant hint would be misleading.
    let grant = (!probe.is_azure_sql_database()).then(|| probe.grant_hint());
    collect_from(
        &mut reader,
        requested,
        probe.capabilities.major.is_some_and(|major| major >= u32::from(memory_clerks::MIN_SQL_SERVER_MAJOR)),
        probe.capabilities.supports_instance(),
        grant.as_deref(),
    )
    .await
}

pub async fn collect_from<R: SqlServerSession>(
    reader: &mut R,
    requested: bool,
    memory_supported: bool,
    instance_supported: bool,
    grant: Option<&str>,
) -> SharedResourceRead {
    let mut coverage = Coverage::default();
    if !requested {
        for source in [&sources::MEMORY_CLERKS, &sources::SCHEDULERS, &sources::INSTANCE_RESOURCES] {
            coverage.not_applicable(source, culprit_model::message!("provider.shared_resources.not_requested"));
        }
        return SharedResourceRead { coverage, ..Default::default() };
    }
    let clerks = if memory_supported {
        Some(memory_clerks::read(reader, MAX_ROWS_PER_SOURCE).await)
    } else {
        coverage.not_applicable(
            &sources::MEMORY_CLERKS,
            culprit_model::message!("provider.mssql.shared_resources.memory_version"),
        );
        None
    };
    let schedulers =
        match clerks.as_ref().and_then(|result| result.as_ref().err()).filter(|error| stops_remaining_reads(error)) {
            Some(error) => Err(error.clone()),
            None => schedulers::read(reader, MAX_ROWS_PER_SOURCE).await,
        };
    let from = SystemTime::now();
    let instance = if instance_supported {
        let prior = schedulers.as_ref().err().filter(|error| stops_remaining_reads(error));
        Some(match prior {
            Some(error) => Err(error.clone()),
            None => crate::resources::reads::instance_admission::read_instance_pressure(reader)
                .await
                .map_err(crate::session::ReadError::into_error)
                .and_then(|point: crate::resources::reads::instance_admission::InstancePressurePoint| {
                    point.observation()
                }),
        })
    } else {
        coverage.not_applicable(
            &sources::INSTANCE_RESOURCES,
            culprit_model::message!("provider.mssql.instance_resources.unsupported"),
        );
        None
    };
    let context = ObservationReadContext::collector(from, SystemTime::now());
    let shutdown = crate::session::settle(reader).await;
    let mut counters = Vec::new();
    let mut observed = false;
    let all_clerks = clerks.as_ref().and_then(|clerks| Some(clerks.as_ref().ok()?.all));
    let clerks = clerks.map(|clerks| clerks.map(|clerks| clerks.largest));
    let counted = [(&sources::MEMORY_CLERKS, clerks, all_clerks), (&sources::SCHEDULERS, Some(schedulers), None)];
    for (source, result, all) in counted {
        let Some(result) = result else { continue };
        let result = culprit_protocol::confirm_shutdown(shutdown, result);
        let result = result.map_err(|error| with_permission_hint(error, grant));
        if let Some(mut samples) = coverage.read_rows(source, result) {
            coverage.completed(source, samples.len());
            if let Some(all) = all.filter(|all| *all > samples.len() as u64) {
                coverage.lacks(source, samples.len(), SourcePart::FirstRows { of: Some(all) });
            }
            observed = true;
            counters.append(&mut samples);
        }
    }
    let instance_resources = instance.and_then(|result| {
        let result = culprit_protocol::confirm_shutdown(shutdown, result);
        let result = result
            .and_then(|point| context.map(|context| (point, context)))
            .map_err(|error| with_permission_hint(error, grant));
        let (point, context) = coverage.read(&sources::INSTANCE_RESOURCES, result)?;
        coverage.completed(&sources::INSTANCE_RESOURCES, 1);
        let complete = point.has_complete_population();
        if !complete {
            coverage.partial(
                &sources::INSTANCE_RESOURCES,
                culprit_model::message!("view.instance_resources.limit.population"),
            );
        }
        Some(Box::new(InstanceResourceRead {
            context,
            source: StateSourceCoverage::collected(INSTANCE_RESOURCES_SOURCE.into(), 1)
                .with_part((!complete).then_some(SourcePart::Because(WhyPartial::LeftOut))),
            observation: Some(Box::new(point)),
            read_complete: true,
        }))
    });
    SharedResourceRead { counters: observed.then_some(counters), instance_resources, coverage }
}

fn with_permission_hint(error: culprit_model::Error, grant: Option<&str>) -> culprit_model::Error {
    if let Some(grant) = grant { crate::sources::permission_hint(error, || grant) } else { error }
}

#[cfg(test)]
mod tests;
