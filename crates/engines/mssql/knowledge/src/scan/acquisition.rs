//! SQL Server scan phases. The host chooses how to schedule the independent reads.
//! Source order, shutdown, evidence and coverage stay with the native readers.
use super::{
    MssqlAcquisition, MssqlScanOriginals, ScanSessions,
    areas::{
        checked_reads::{self, CheckedReads},
        jobs, memory_failures, native_failures, operations, page_waits, task_space,
    },
    catalog::{self, SchemaPart},
    populations::{self, Workloads},
    resources::{self, ResourcePart},
    server::{self, ServerRead},
    signals,
};
use crate::{
    catalog::reads::database_properties::collect_posture,
    probe::{self, Probe},
    session, sources,
};
use culprit_model::{
    Capability, Coverage, Engine, Environment, Result, SnapshotBaseFields, UtcInstant,
    snapshot_options::SnapshotOptions,
};
use culprit_protocol::CollectionStop;
use std::time::Instant;

pub struct ScanRequest<'a> {
    connection: &'a str,
    environment: Environment,
    engine: Engine,
    options: &'a SnapshotOptions,
    automatic: bool,
    started: Instant,
    taken_at: chrono::DateTime<chrono::Utc>,
}

impl<'a> ScanRequest<'a> {
    /// Validate the requested population before the transport opens even a probe session.
    pub fn start(
        connection: &'a str,
        environment: Environment,
        engine: Engine,
        options: &'a SnapshotOptions,
        automatic: bool,
    ) -> Result<Self> {
        if let Some(population) = &options.workload_population {
            crate::query_store::replicas::requested_group(population)?;
        }
        Ok(Self {
            connection,
            environment,
            engine,
            options,
            automatic,
            started: Instant::now(),
            taken_at: chrono::Utc::now(),
        })
    }

    pub fn bind<'s, S: ScanSessions>(self, sessions: &'s S, probe: Probe) -> SnapshotRead<'s, 'a, S> {
        SnapshotRead { sessions, request: self, probe }
    }

    fn elapsed_ms(&self) -> f64 {
        self.started.elapsed().as_secs_f64() * 1_000.0
    }
}

pub struct SnapshotRead<'s, 'a, S: ScanSessions> {
    sessions: &'s S,
    request: ScanRequest<'a>,
    probe: Probe,
}

impl<S: ScanSessions> SnapshotRead<'_, '_, S> {
    pub async fn workloads(&self) -> Result<Workloads> {
        populations::collect(self.sessions, &self.probe, self.request.options, self.request.automatic).await
    }

    pub async fn schema(&self) -> Result<SchemaPart> {
        let mut client = self.sessions.application();
        let schema = catalog::collect_schema(&mut client, &self.probe).await;
        session::finish(&mut client, Ok(schema)).await
    }

    pub async fn server(&self) -> Result<ServerRead> {
        let mut client = self.sessions.application();
        let server = server::collect(&mut client, self.sessions, &self.probe, self.request.options).await;
        session::finish(&mut client, Ok(server)).await
    }

    /// Return the connection to the statistics pool only after the history read settles.
    pub async fn resources(&self) -> Result<ResourcePart> {
        if !self.probe.is_azure_sql_database() {
            return Ok(ResourcePart::default());
        }
        let mut io = self.sessions.resource_history();
        let result = resources::snapshot_from(&mut io).await;
        if result
            .as_ref()
            .is_err_and(|error| CollectionStop::from_error(error) == CollectionStop::CancellationUnconfirmed)
        {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        Ok(resources::resource_part(result, self.probe.can_read_dmvs(), &self.probe.grant_hint()))
    }

    /// The driver asks this beside the other parts, so a scan takes longer only if these take longer than all of them.
    pub async fn checked_reads(&self) -> CheckedReads {
        checked_reads::collect(self.sessions, &self.probe).await
    }

    pub async fn finish(
        self,
        mut workloads: Workloads,
        mut schema: SchemaPart,
        mut server: ServerRead,
        resources: ResourcePart,
        checked: CheckedReads,
    ) -> Result<MssqlAcquisition> {
        let mut base = self.base(&mut workloads, schema.outcome, &mut server, resources.outcome, resources.signals)?;
        let mut client = self.sessions.application();
        let compilation = workloads.take_compilation();
        let signals = signals::collect(
            &mut client,
            self.sessions,
            &self.probe,
            &mut workloads.participants(),
            compilation,
            signals::SignalInputs {
                tables: &mut schema.rows.tables,
                indexes: &mut schema.rows.indexes,
                settings: &mut server.settings,
                pressure: &mut server.pressure,
            },
        )
        .await;
        let mut posture_coverage = Coverage::default();
        let posture =
            collect_posture(&mut client, &self.probe, server.database_properties.as_deref(), &mut posture_coverage)
                .await;
        session::finish(&mut client, Ok(())).await?;
        base.waits = server.waits;
        base.settings = server.settings;
        base.query_families = server.query_families;
        for coverage in signals.coverage.into_iter().chain([posture_coverage]) {
            self.account(coverage, &mut base);
        }
        let storage = operations::collect(
            self.sessions,
            &self.probe,
            super::target(self.sessions, &self.probe),
            &base.server,
            base.identity.as_ref(),
        )
        .await;
        self.account(checked.coverage, &mut base);
        let extra = self.followups().await;
        let originals = MssqlScanOriginals {
            cleanup: server.cleanup,
            page_waits: extra.page_waits,
            jobs: extra.jobs,
            compiler_gateways: server.compiler_gateways,
            compilation: signals.compilation,
            task_space: extra.task_space,
            pressure: server.pressure,
            catalog: schema.rows,
            resources: resources.samples,
            posture,
            indexed_views: schema.indexed_views,
            database_properties: server.database_properties,
            storage,
            memory_failures: extra.memory_failures,
            extended_events: extra.extended_events,
            plan_cache: server.plan_cache,
            tuning: server.tuning,
            checked: checked.rows,
        };
        let (host, port) = self.sessions.endpoint();
        base.identity = Some(workloads.database_identity(&base.server.database, host, port)?);
        base.duration_ms = self.request.elapsed_ms();
        Ok(MssqlAcquisition {
            base,
            originals,
            followup_coverage: extra.coverage.into_iter().map(|part| self.seen(part)).collect(),
            workloads: workloads.into_readings(self.platforms()),
        })
    }

    fn base(
        &self,
        workloads: &mut Workloads,
        schema: Coverage,
        server: &mut ServerRead,
        resources: Coverage,
        resource_signals: Vec<culprit_model::resources::Signal>,
    ) -> Result<SnapshotBaseFields> {
        let probe = &self.probe;
        let taken_at = self.request.taken_at;
        let mut outcome = Coverage::default();
        super::coverage::server_start(&mut outcome, probe);
        let (expected_have, expected_missing) = probe::expected_capabilities(probe);
        for capability in [Capability::EstimatedPlans, Capability::Sessions] {
            if expected_have.contains(&capability) {
                outcome.delivered(capability);
            }
        }
        for m in expected_missing {
            if matches!(m.capability, Capability::EstimatedPlans | Capability::Sessions) {
                outcome.missing_capability(m);
            }
        }
        outcome.merge(schema);
        outcome.merge(std::mem::take(&mut server.outcome));
        outcome.merge(resources);
        if probe.is_azure_sql_database() {
            match workloads.take_configured_log_rates() {
                Some(Ok(read)) => {
                    outcome.completed(&sources::CONFIGURED_LOG_RATES, 1);
                    server.pressure.get_or_insert_with(Default::default).configured_log_rates = Some(read);
                }
                Some(Err(error)) => outcome.source_failed(&sources::CONFIGURED_LOG_RATES, &error),
                None => outcome.recorded(
                    &sources::CONFIGURED_LOG_RATES,
                    culprit_model::SourceState::Unavailable,
                    culprit_model::message!("view.configured_log_rates.unavailable"),
                ),
            }
        }
        if !resource_signals.is_empty() {
            server.pressure.get_or_insert_with(Default::default).base.signals.extend(resource_signals);
        }
        let mut base = super::database_fields(
            taken_at.format("%Y%m%dT%H%M%SZ").to_string(),
            self.request.connection.to_owned(),
            self.request.environment,
            UtcInstant::parse(&taken_at.format("%Y-%m-%dT%H:%M:%SZ").to_string())?,
            self.request.elapsed_ms(),
            probe::server_info(probe, Vec::new(), Vec::new(), self.request.engine),
        );
        self.account(outcome, &mut base);
        Ok(base)
    }

    fn platforms(&self) -> &'static [&'static str] {
        crate::rights::platforms(self.probe.capabilities)
    }

    /// What a part of the scan read. A part doesn't know which server it comes from, nor what the login may see there.
    fn seen(&self, part: Coverage) -> Coverage {
        part.on_platforms(self.platforms()).seen_with(|right| self.probe.held(right))
    }

    fn account(&self, part: Coverage, base: &mut SnapshotBaseFields) {
        self.seen(part).apply_to(&mut base.server, &mut base.notes, &mut base.sources, &mut base.closed);
    }

    async fn followups(&self) -> Followups {
        let options = self.request.options;
        let (memory_failures, memory_coverage) = memory_failures::collect(
            self.sessions,
            options.requests_source(sources::MEMORY_FAILURES.name),
            self.probe.capabilities.edition.code(),
        )
        .await;
        let (page_waits, page_coverage) = page_waits::collect(
            self.sessions,
            options.requests_source(sources::PAGE_WAIT_TARGETS.name),
            options.collect_shared_resources,
        )
        .await;
        let (task_space, task_coverage) =
            task_space::collect(self.sessions, options.requests_source(sources::TASK_SPACE.name)).await;
        let mut coverage = vec![memory_coverage, page_coverage, task_coverage];
        let (jobs, extended_events) = if options.collect_native_failures {
            let (jobs, job_coverage) = jobs::collect(self.sessions).await;
            coverage.push(job_coverage);
            let (events, event_coverage) = native_failures::collect(self.sessions).await;
            coverage.push(event_coverage);
            (jobs, events)
        } else {
            (None, None)
        };
        Followups { memory_failures, page_waits, task_space, jobs, extended_events, coverage }
    }
}

struct Followups {
    memory_failures: Option<crate::memory_failures::MemoryFailureSnapshot>,
    page_waits: Option<crate::request_work::page_waits::NativePageWaitSnapshot>,
    task_space: Option<crate::request_work::task_space::NativeTaskSpaceSnapshot>,
    jobs: Option<crate::agent_jobs::capture::AgentInventory>,
    extended_events: Option<crate::native_failures::extended_events::MssqlExtendedEventsSnapshot>,
    coverage: Vec<Coverage>,
}

#[cfg(test)]
mod tests;
