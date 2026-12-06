//! A SQL Server scan supplies portable fields and separately settled native evidence.
use culprit_core::{
    Coverage, Environment, MeasurementScope, Observation, ObservationBody, Result, ServerInfo, Snapshot, SnapshotBase,
    SnapshotBaseFields, SnapshotNative, SnapshotOptions, UtcInstant, facts::MssqlFact,
};

#[derive(Clone)]
pub(super) struct ScanEvidence {
    pub base: SnapshotBaseFields,
    pub native: SnapshotNative,
}

impl ScanEvidence {
    pub fn new(
        id: String,
        connection: String,
        environment: Environment,
        taken_at: UtcInstant,
        duration_ms: f64,
        server: ServerInfo,
    ) -> Self {
        let native = SnapshotNative::empty(server.engine.clone());
        let base = SnapshotBaseFields {
            id,
            connection,
            environment,
            taken_at,
            duration_ms,
            server,
            identity: None,
            runtime_populations: None,
            workload: None,
            query_families: Vec::new(),
            tables: Vec::new(),
            indexes: Vec::new(),
            columns: Vec::new(),
            foreign_keys: Vec::new(),
            missing_indexes: Vec::new(),
            statistics: Vec::new(),
            constraints: Vec::new(),
            histograms: None,
            settings: Vec::new(),
            waits: Vec::new(),
            resources: Vec::new(),
            pressure: None,
            deadlocks: None,
            evictions_before: None,
            sizes_before: None,
            scan_request: None,
            notes: Vec::new(),
            sources: Vec::new(),
        };
        Self { base, native }
    }

    pub fn record(&mut self, source: impl Into<culprit_model::SourceId>, scope: MeasurementScope, fact: MssqlFact) {
        self.native.observations.push(Observation::new(source, scope, ObservationBody::Engine(fact.into())));
    }

    pub fn apply_coverage(&mut self, coverage: Coverage) {
        coverage.apply_to(&mut self.base.server, &mut self.base.notes, &mut self.base.sources);
    }

    pub fn finish(mut self, options: &SnapshotOptions) -> Result<Snapshot> {
        self.base.scan_request = self.native.record_request(options);
        Snapshot::from_parts(SnapshotBase::assemble(self.base, Coverage::default())?, self.native)
    }
}
