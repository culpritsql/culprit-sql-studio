//! Portable scan fields and the PostgreSQL originals known before host plan composition.
use std::collections::BTreeMap;

use culprit_model::{
    DatabaseLocation, Result, SnapshotBase,
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, IndexStat, StatisticsInfo, TableStat},
    resources::{OperationalCounter, SequenceCapacity},
};
use culprit_protocol::CollectionStop;

use crate::{maintenance::FreezeAge, settings::cohort::PostgresSettingsRead, timescale::HypertableStorage};

#[derive(Default)]
pub struct ScanCatalog {
    pub tables: Vec<TableStat>,
    pub indexes: Vec<IndexStat>,
    pub columns: Vec<ColumnInfo>,
    pub foreign_keys: Vec<ForeignKey>,
    pub statistics: Vec<StatisticsInfo>,
    pub constraints: Vec<ConstraintIssue>,
    pub hypertables: BTreeMap<(String, String), HypertableStorage>,
}

#[derive(Default)]
pub struct ScanOperations {
    pub freeze_ages: Vec<FreezeAge>,
    pub counters: Vec<OperationalCounter>,
    pub sequences: Vec<SequenceCapacity>,
    /// Extension filtering publishes the remaining ages after the other operational points.
    pub timescale_filtered: bool,
}

pub struct PostgresAcquisition<Setting> {
    base: SnapshotBase,
    hypertables: BTreeMap<(String, String), HypertableStorage>,
    settings: Option<Box<PostgresSettingsRead<Setting>>>,
    operations: ScanOperations,
}

impl<Setting> PostgresAcquisition<Setting> {
    pub fn new(
        base: SnapshotBase,
        hypertables: BTreeMap<(String, String), HypertableStorage>,
        settings: Option<Box<PostgresSettingsRead<Setting>>>,
        operations: ScanOperations,
    ) -> Result<Self> {
        let fields = base.fields();
        let identity = fields.identity.as_ref().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        if fields.server.engine != culprit_postgres_portable::ID
            || fields.workload.is_some()
            || !matches!(identity.location, DatabaseLocation::Server { .. })
            || hypertables.keys().any(|(schema, name)| {
                !fields.tables.iter().any(|row| row.schema == *schema && row.name == *name && row.storage.is_some())
            })
        {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(Self { base, hypertables, settings, operations })
    }

    pub fn base(&self) -> &SnapshotBase {
        &self.base
    }

    pub fn into_parts(
        self,
    ) -> (
        SnapshotBase,
        BTreeMap<(String, String), HypertableStorage>,
        Option<Box<PostgresSettingsRead<Setting>>>,
        ScanOperations,
    ) {
        (self.base, self.hypertables, self.settings, self.operations)
    }
}

use culprit_model::{
    t,
    waits::{WaitClass, WaitStat},
};

/// Native per-statement I/O totals. PostgreSQL accumulates parallel workers' BufferUsage timers in the leader:
/// https://github.com/postgres/postgres/blob/REL_18_STABLE/src/backend/executor/instrument.c#L201-L227
/// These timers can overlap elapsed execution, so subtraction cannot establish CPU, locks or an untimed residual.
/// Shared WAL writer/commit timings have their own scope and are not included here.
pub fn statement_io_waits(statements_io_ms: f64) -> Vec<WaitStat> {
    if !statements_io_ms.is_finite() || statements_io_ms <= 0.0 {
        return Vec::new();
    }
    vec![WaitStat {
        mechanism: None,
        category: Some(WaitClass::Io),
        wait_type: Some(t!("provider.postgres.wait.data_files")),
        wait_ms: Some(statements_io_ms),
        tasks: None,
    }]
}
