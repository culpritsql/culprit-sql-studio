//! Attach the SQL Server scan's families in stable observation order at native composition.
use super::{MssqlFact, bind_operational_scan};
use crate::{
    Observation, ObservationBody, PostureSnapshot, Pressure, ResourceSample, SnapshotNative, WaitStat,
    operations::IndexUsageScope,
    source_id,
    telemetry::{
        CleanupSnapshot, CompilationSnapshot, CompilerAdmissionSnapshot, DATABASE_PROPERTIES_SOURCE,
        MSSQL_AGENT_JOBS_SOURCE, MssqlAgentJobsSnapshot, PageWaitSnapshot, TaskSpaceSnapshot,
    },
};
use culprit_model::{Coverage, MeasurementScope, SnapshotBaseFields};
use culprit_mssql::scan::MssqlScanOriginals;

/// Families whose retained read still contains a host-typed activity, observation or resource projection.
pub struct MssqlScanBindings {
    pub cleanup: Vec<CleanupSnapshot>,
    pub compiler_admission: Option<CompilerAdmissionSnapshot>,
    pub compilation: Option<CompilationSnapshot>,
    pub posture: Option<PostureSnapshot>,
    pub waits: Vec<WaitStat>,
    pub resources: Vec<ResourceSample>,
    pub pressure: Option<Pressure>,
    pub page_waits: Option<PageWaitSnapshot>,
    pub task_space: Option<TaskSpaceSnapshot>,
    pub jobs: Option<MssqlAgentJobsSnapshot>,
}

impl SnapshotNative {
    pub fn bind_mssql_scan(
        &mut self,
        base: &mut SnapshotBaseFields,
        originals: MssqlScanOriginals,
        bindings: MssqlScanBindings,
    ) -> Coverage {
        if let Some(read) = originals.indexed_views {
            self.record_mssql(source_id::INDEXES, MeasurementScope::Database, MssqlFact::IndexedViews(read));
        }
        self.observations.push(Observation::database(
            source_id::INDEXES,
            ObservationBody::IndexUsageScope(IndexUsageScope::ConnectedMember),
        ));
        for read in bindings.cleanup {
            self.record_mssql(read.source.clone(), MeasurementScope::Database, MssqlFact::Cleanup(Box::new(read)));
        }
        if let Some(read) = bindings.compiler_admission {
            self.record_mssql(
                source_id::COMPILATION_GATEWAYS,
                MeasurementScope::Server,
                MssqlFact::CompilerAdmission(Box::new(read)),
            );
        }
        if let Some(read) = originals.database_properties {
            self.record_mssql(
                DATABASE_PROPERTIES_SOURCE,
                MeasurementScope::Database,
                MssqlFact::DatabasePropertiesRead(read),
            );
        }
        if let Some(compilation) = bindings.compilation {
            self.record_mssql(
                source_id::QUERY_COMPILATION,
                MeasurementScope::Database,
                MssqlFact::QueryCompilation(Box::new(compilation)),
            );
        }
        if let Some(posture) = bindings.posture {
            self.observations
                .push(Observation::database(crate::POSTURE_SOURCE, ObservationBody::Posture(Box::new(posture))));
        }
        self.record_mssql_catalog(base, originals.catalog);
        base.waits = self.record_waits(bindings.waits);
        base.resources = self.record_resources(bindings.resources);
        if let Some(pressure) = bindings.pressure {
            base.pressure = Some(pressure.base);
            self.pressure = Some(pressure.native);
        }
        self.plan_cache = originals.plan_cache;
        self.tuning = originals.tuning;
        let storage = bind_operational_scan(&base.server.database, originals.storage);
        self.observations.extend(storage.observations);
        self.suspect_pages = storage.suspect_pages;
        if let Some(read) = originals.memory_failures {
            self.record_mssql(read.source.clone(), read.scope, MssqlFact::MemoryFailures(Box::new(read)));
        }
        if let Some(read) = bindings.page_waits {
            self.record_mssql(
                source_id::PAGE_WAIT_TARGETS,
                MeasurementScope::Database,
                MssqlFact::PageWaits(Box::new(read)),
            );
        }
        if let Some(read) = bindings.task_space {
            self.record_mssql(
                source_id::TASK_SPACE,
                MeasurementScope::Server,
                MssqlFact::TaskSpaceRead(Box::new(read)),
            );
        }
        if let Some(snapshot) = bindings.jobs {
            self.record_mssql(
                MSSQL_AGENT_JOBS_SOURCE,
                MeasurementScope::Server,
                MssqlFact::AgentJobs { snapshot: Box::new(snapshot), read_complete: true },
            );
        }
        if let Some(read) = originals.extended_events {
            self.record_mssql(read.source.clone(), MeasurementScope::Server, MssqlFact::ExtendedEvents(Box::new(read)));
        }
        storage.coverage
    }

    fn record_mssql(&mut self, source: impl Into<String>, scope: MeasurementScope, fact: MssqlFact) {
        self.observations.push(Observation::new(source.into(), scope, ObservationBody::Engine(fact.into())));
    }
}
