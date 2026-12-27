//! Portable data delivered by a scan. Native evidence is paired with this value by the composition owner.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    CollectorNote, Coverage, DatabaseIdentity, Result, ScanReference, ServerInfo, SourceOutcome, UtcInstant,
    catalog::{
        ColumnHistogram, ColumnInfo, ConstraintIssue, ForeignKey, IndexStat, MissingIndex, Setting, StatisticsInfo,
        TableMatch, TableStat,
    },
    resources::{CountBaseline, DeadlockReport, Pressure, ScanRequestSummary, SizeBaseline},
    waits::WaitStat,
    workload::{QueryFamily, QueryStat, RuntimePopulationCatalog, Workload},
};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum Environment {
    Production,
    Staging,
    #[default]
    Development,
    Local,
}

impl Environment {
    /// Stable selector shared by the snapshot wire and localized environment names.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Staging => "staging",
            Self::Development => "development",
            Self::Local => "local",
        }
    }

    pub fn is_production(self) -> bool {
        self == Environment::Production
    }
}

/// Portable data from a scan before its recorded and newly settled coverage have been joined.
#[derive(Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SnapshotBaseFields {
    pub id: String,
    pub connection: String,
    pub environment: Environment,
    pub taken_at: UtcInstant,
    pub duration_ms: f64,
    pub server: ServerInfo,
    pub identity: Option<DatabaseIdentity>,
    pub runtime_populations: Option<RuntimePopulationCatalog>,
    pub workload: Option<Workload>,
    pub query_families: Vec<QueryFamily>,
    pub tables: Vec<TableStat>,
    pub indexes: Vec<IndexStat>,
    pub columns: Vec<ColumnInfo>,
    pub foreign_keys: Vec<ForeignKey>,
    pub missing_indexes: Vec<MissingIndex>,
    pub statistics: Vec<StatisticsInfo>,
    pub constraints: Vec<ConstraintIssue>,
    pub histograms: Option<Vec<ColumnHistogram>>,
    pub settings: Vec<Setting>,
    pub waits: Vec<WaitStat>,
    pub resources: Vec<crate::resources::ResourceSample>,
    pub pressure: Option<Pressure>,
    pub deadlocks: Option<DeadlockReport>,
    pub evictions_before: Option<CountBaseline>,
    pub sizes_before: Option<SizeBaseline>,
    pub scan_request: Option<ScanRequestSummary>,
    pub notes: Vec<CollectorNote>,
    pub sources: Vec<SourceOutcome>,
    /// What the login may not read, by the right that it lacks.
    pub closed: Vec<crate::ClosedSources>,
}

impl SnapshotBaseFields {
    /// Takes back whether this source could be read, because a new reading says it. The notes of the one before stay.
    pub fn read_again(&mut self, source: &str) {
        self.sources.retain(|known| !crate::coverage::same_source(&known.source, source));
        crate::coverage::forget_closed(&mut self.closed, source);
    }
}

#[derive(Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate, source = Self::admission_owner)]
pub struct SnapshotBase {
    fields: SnapshotBaseFields,
}

impl From<&SnapshotBase> for ScanReference {
    fn from(base: &SnapshotBase) -> Self {
        let scan = base.fields();
        Self {
            id: (!scan.id.is_empty()).then(|| scan.id.clone()),
            taken_at: scan.taken_at.to_string(),
            database: Some(scan.server.database_read(scan.identity.as_ref())),
        }
    }
}

impl SnapshotBase {
    fn admission_owner(&self) -> crate::EngineId {
        self.fields.server.engine.clone()
    }

    pub fn assemble(mut fields: SnapshotBaseFields, coverage: Coverage) -> Result<Self> {
        if fields.identity.as_ref().is_some_and(|identity| {
            identity.engine != fields.server.engine || identity.database != fields.server.database
        }) {
            return Err(crate::invalid_source());
        }
        if !coverage.is_empty() {
            coverage.apply_to(&mut fields.server, &mut fields.notes, &mut fields.sources, &mut fields.closed);
        }
        Ok(Self { fields })
    }

    pub fn fields(&self) -> &SnapshotBaseFields {
        &self.fields
    }

    pub fn into_fields(self) -> SnapshotBaseFields {
        self.fields
    }

    pub fn table_match(&self, schema: Option<&str>, table: &str) -> Option<TableMatch> {
        TableMatch::find(self.fields.tables.iter().map(|t| (t.schema.as_str(), t.name.as_str())), schema, table)
    }

    pub fn table(&self, schema: &str, table: &str) -> Option<&TableStat> {
        let position = self.table_match(Some(schema), table)?.position()?;
        self.fields.tables.get(position)
    }

    pub fn indexes_on<'a>(&'a self, schema: &'a str, table: &'a str) -> impl Iterator<Item = &'a IndexStat> + 'a {
        self.fields
            .indexes
            .iter()
            .filter(move |row| row.schema.eq_ignore_ascii_case(schema) && row.table.eq_ignore_ascii_case(table))
    }

    pub fn setting(&self, name: &str) -> Option<&Setting> {
        self.fields.settings.iter().find(|row| row.name.eq_ignore_ascii_case(name))
    }

    pub fn queries(&self) -> &[QueryStat] {
        self.fields.workload.as_ref().map_or(&[], |workload| workload.queries.as_slice())
    }

    pub fn source_outcome(&self, name: &str) -> Option<&SourceOutcome> {
        crate::coverage::source_outcome(&self.fields.sources, name)
    }
}
