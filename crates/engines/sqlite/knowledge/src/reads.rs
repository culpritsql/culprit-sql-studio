//! A declaration describes pure evidence. It does not open a file, run a pragma or settle the session.

use culprit_model::{DatabaseIdentity, DatabaseLocation, EngineOwners, Error, ErrorCode, Result, Source, SourceId, t};
use culprit_protocol::{
    CapturedRead, CollectionBudget, CollectionSubject, CollectionTarget, DatasetFields, EngineTypes, MeaningKey,
    SelectionFields, SourcePartition,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{ID, catalog, file, invalid};

pub const CATALOG: &str = "catalog";
pub const STATISTICS: &str = "statistics";
pub const SIZES: &str = "sizes";
pub const SETTINGS: &str = "settings";
pub const QUERY_LOG: &str = "query log";
pub const WAL_FILE: &str = "wal_file";
pub const SCHEMA_SOURCE: &str = "sqlite_schema";
pub const STAT_SOURCE: &str = "sqlite_stat1";
pub const FILE_SOURCE: &str = "sqlite-file-metadata";
pub const SEQUENCE_SOURCE: &str = "sqlite_sequence";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum FileDataset {
    Tables,
    Indexes,
    Columns,
    ForeignKeys,
    Objects,
    Triggers,
    Statistics,
    Sequences,
    Settings,
    Operational,
    Sizes,
    QueryLog,
    Integrity,
    WalFile,
}

impl FileDataset {
    pub fn is_baseline(self) -> bool {
        matches!(self, Self::Settings | Self::Operational)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct FileScope {
    pub database: DatabaseIdentity,
}
impl FileScope {
    pub fn is_valid(&self) -> bool {
        Self::matches_file(&self.database)
    }

    fn matches_file(database: &DatabaseIdentity) -> bool {
        database.engine == ID
            && crate::label(&database.database)
            && matches!(&database.location, DatabaseLocation::File { path } if !path.is_empty() && !path.contains('\0'))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Available,
    NotApplicable,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FileFeatures {
    pub stat1: bool,
    pub sqlite_sequence: bool,
    pub app_query_log: bool,
    pub dbstat: bool,
    pub wal: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sharing {
    MaskCatalogAndOmitSql,
    Measurements,
    QualifiedQueryLog,
}

#[derive(Clone)]
pub struct Read {
    pub source: &'static str,
    pub dataset: FileDataset,
    pub sql: &'static [&'static str],
    pub sharing: Sharing,
    pub explicit_only: bool,
    pub max_rows: u32,
}
impl Read {
    pub fn statements(&self) -> Vec<String> {
        match self.dataset {
            FileDataset::Tables => vec![catalog::tables_with_keys()],
            FileDataset::Settings | FileDataset::Operational => file::FilePragma::ALL.map(file::FilePragma::sql).into(),
            _ => self.sql.iter().map(|statement| (*statement).into()).collect(),
        }
    }

    pub fn source_id(&self) -> Result<SourceId> {
        SourceId::parse(self.source)
    }

    pub fn availability(&self, file: FileFeatures) -> Availability {
        use FileDataset::*;
        match self.dataset {
            Statistics if !file.stat1 => Availability::NotApplicable,
            Sequences if !file.sqlite_sequence => Availability::NotApplicable,
            QueryLog if !file.app_query_log => Availability::NotApplicable,
            Sizes if !file.dbstat => Availability::NotApplicable,
            WalFile if !file.wal => Availability::NotApplicable,
            _ => Availability::Available,
        }
    }

    pub(crate) fn statement_timeout_ms(&self, caller: &CollectionBudget) -> u32 {
        let timeout = match self.dataset {
            FileDataset::Sizes | FileDataset::Integrity => 3_000,
            FileDataset::QueryLog => CollectionBudget::upper_limits().statement_timeout_ms,
            _ => file::METADATA_TIMEOUT_MS,
        };
        timeout.min(caller.statement_timeout_ms).min(caller.total_timeout_ms)
    }

    pub fn budget(&self, caller: &CollectionBudget) -> Result<CollectionBudget> {
        caller.validate()?;
        Ok(caller.intersection(&CollectionBudget {
            page_rows: self.max_rows.min(CollectionBudget::upper_limits().page_rows),
            max_snapshot_rows: self.max_rows,
            statement_timeout_ms: self.statement_timeout_ms(caller),
            ..CollectionBudget::upper_limits()
        }))
    }
}

pub trait DeclaredRead: EngineTypes<Scope = FileScope, Target = FileScope, Dataset = FileDataset> {
    const READ: Read;
    fn valid_row(row: &Self::Row) -> bool;

    fn validate(read: &CapturedRead<Self>, budget: &CollectionBudget) -> Result<()>
    where
        Self: Sized,
    {
        read.validate()?;
        let description = &read.description;
        let scope = &description.scope;
        if !scope.is_valid()
            || description.target.database() != Some(&scope.database)
            || description.partition != SourcePartition::Target
            || description.source.as_str() != Self::READ.source
            || !matches!(description.observation, culprit_protocol::ObservationFrame::Snapshot { .. })
            || read.rows.iter().any(|sample| sample.source != Self::READ.source || !Self::valid_row(&sample.row))
        {
            return Err(invalid());
        }
        if read.rows.len() > Self::READ.budget(budget)?.max_snapshot_rows as usize {
            return Err(culprit_protocol::CollectionStop::RowLimit.error());
        }
        Ok(())
    }
}

macro_rules! reads {
    ($($name:ident: $dataset:ident, $source:expr, $row:ty, $check:expr, $share:ident, $explicit:literal, $limit:expr, [$($sql:expr),*];)+) => {
        $(
            pub struct $name;
            impl EngineTypes for $name {
                type Row = $row;
                type Scope = FileScope;
                type Target = FileScope;
                type Dataset = FileDataset;
            }
            impl DeclaredRead for $name {
                const READ: Read = Read {
                    source: $source, dataset: FileDataset::$dataset, sql: &[$($sql),*],
                    sharing: Sharing::$share, explicit_only: $explicit, max_rows: $limit,
                };
                fn valid_row(row: &Self::Row) -> bool { ($check)(row) }
            }
        )+
        pub const READS: &[Read] = &[$($name::READ),+];
    };
}

reads! {
    Tables: Tables, SCHEMA_SOURCE, catalog::SchemaRow, |r: &catalog::SchemaRow| r.is_valid() && r.kind == catalog::ObjectKind::Table, MaskCatalogAndOmitSql, false, 10_000, [];
    Indexes: Indexes, SCHEMA_SOURCE, catalog::IndexRow, catalog::IndexRow::is_valid, MaskCatalogAndOmitSql, false, 10_000, [catalog::SCHEMA, catalog::INDEXES, catalog::INDEX_KEYS];
    Columns: Columns, SCHEMA_SOURCE, catalog::ColumnRow, catalog::ColumnRow::is_valid, MaskCatalogAndOmitSql, false, 25_000, [catalog::SCHEMA, catalog::COLUMNS];
    ForeignKeys: ForeignKeys, SCHEMA_SOURCE, catalog::ForeignKeyRow, catalog::ForeignKeyRow::is_valid, MaskCatalogAndOmitSql, false, 10_000, [catalog::SCHEMA, catalog::FOREIGN_KEYS];
    Objects: Objects, SCHEMA_SOURCE, catalog::SchemaRow, catalog::SchemaRow::is_valid, MaskCatalogAndOmitSql, false, 10_000, [catalog::SCHEMA];
    Triggers: Triggers, SCHEMA_SOURCE, catalog::SchemaRow, |r: &catalog::SchemaRow| r.is_valid() && r.kind == catalog::ObjectKind::Trigger, MaskCatalogAndOmitSql, false, 10_000, [catalog::SCHEMA];
    Statistics: Statistics, STAT_SOURCE, catalog::Stat1Row, catalog::Stat1Row::is_valid, MaskCatalogAndOmitSql, false, 10_000, [catalog::SCHEMA_CONTAINS, catalog::STATISTICS];
    Sequences: Sequences, SEQUENCE_SOURCE, catalog::SequenceRow, |r: &catalog::SequenceRow| crate::label(&r.table), MaskCatalogAndOmitSql, false, 10_000, [catalog::SCHEMA_CONTAINS, catalog::SEQUENCES];
    Settings: Settings, FILE_SOURCE, file::PragmaRow, |r: &file::PragmaRow| r.value().is_ok(), Measurements, false, 6, [];
    Operational: Operational, FILE_SOURCE, file::FileHealth, file::FileHealth::is_valid, Measurements, false, 1, [];
    Sizes: Sizes, SIZES, catalog::SizeRow, |r: &catalog::SizeRow| crate::label(&r.object), MaskCatalogAndOmitSql, false, 10_000, [file::DBSTAT_PROBE, file::DBSTAT];
    QueryLog: QueryLog, QUERY_LOG, file::QueryLogRow, file::QueryLogRow::is_valid, QualifiedQueryLog, false, 10_000, [];
    Integrity: Integrity, FILE_SOURCE, file::IntegrityRow, |_: &file::IntegrityRow| true, Measurements, true, 1, [file::INTEGRITY];
    Wal: WalFile, WAL_FILE, file::FileHealth, |r: &file::FileHealth| r.is_valid() && r.wal_bytes.is_some(), Measurements, false, 1, [];
}

/// The existing provider read routes for retained file evidence. Query logs are an external scan input.
pub const RECIPES: &[(FileDataset, &str)] = &[
    (FileDataset::Settings, "sqlite.settings"),
    (FileDataset::Operational, "sqlite.operational"),
    (FileDataset::Tables, "sqlite.tables"),
    (FileDataset::Indexes, "sqlite.indexes"),
    (FileDataset::Columns, "sqlite.columns"),
    (FileDataset::ForeignKeys, "sqlite.foreign-keys"),
    (FileDataset::Objects, "sqlite.objects"),
    (FileDataset::Triggers, "sqlite.triggers"),
    (FileDataset::Statistics, "sqlite.statistics"),
    (FileDataset::Sequences, "sqlite.sequences"),
];

pub fn selected_read(dataset: FileDataset) -> Option<&'static Read> {
    RECIPES.iter().find(|(registered, _)| *registered == dataset)?;
    READS.iter().find(|read| read.dataset == dataset)
}

pub fn claims(key: &MeaningKey) -> Result<bool> {
    if !reserves_selected_source(key.source.as_str()) {
        return Ok(false);
    }
    if key.owner != ID {
        return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
    }
    Ok(true)
}

fn reserves_selected_source(source: &str) -> bool {
    RECIPES.iter().filter_map(|(dataset, _)| selected_read(*dataset)).any(|read| read.source == source)
}

pub fn validate_selected_scope(
    dataset: FileDataset,
    target: &CollectionTarget,
    partition: &SourcePartition,
    source: &str,
    coverage: &[&str],
) -> Result<()> {
    let read = selected_read(dataset).ok_or_else(invalid)?;
    let database = target.database().ok_or_else(invalid)?;
    if FileScope::matches_file(database)
        && database.incarnation.is_some()
        && *partition == SourcePartition::Target
        && source == read.source
        && coverage == [read.source]
    {
        Ok(())
    } else {
        Err(invalid())
    }
}

pub fn capture_dataset(
    subject: &CollectionSubject,
    selection: &SelectionFields<FileScope, FileDataset>,
) -> Result<FileDataset> {
    subject.require_database()?;
    let unsupported = || Error::new(ErrorCode::Unsupported, t!("collection.unsupported"));
    let SelectionFields::Snapshot { dataset, target } = selection else {
        return Err(unsupported());
    };
    if target.is_some() {
        return Err(unsupported());
    }
    use DatasetFields::*;
    let dataset = match dataset {
        Settings => FileDataset::Settings,
        Operational => FileDataset::Operational,
        Tables => FileDataset::Tables,
        Indexes => FileDataset::Indexes,
        Columns => FileDataset::Columns,
        ForeignKeys => FileDataset::ForeignKeys,
        Objects => FileDataset::Objects,
        Triggers => FileDataset::Triggers,
        Statistics => FileDataset::Statistics,
        Sequences => FileDataset::Sequences,
        _ => return Err(unsupported()),
    };
    RECIPES.iter().any(|(registered, _)| *registered == dataset).then_some(dataset).ok_or_else(unsupported)
}

pub const CATALOG_SOURCE: Source = Source {
    name: CATALOG,
    reads: culprit_model::catalog_key!("provider.sqlite.source.catalog"),
    delivers: &[culprit_model::Capability::TableStats],
};
pub const STATISTICS_SOURCE: Source = Source {
    name: STATISTICS,
    reads: culprit_model::catalog_key!("provider.sqlite.source.planner_statistics"),
    delivers: &[culprit_model::Capability::Statistics],
};
pub const SIZES_SOURCE: Source =
    Source { name: SIZES, reads: culprit_model::catalog_key!("provider.sqlite.source.sizes"), delivers: &[] };
pub const SETTINGS_SOURCE: Source =
    Source { name: SETTINGS, reads: culprit_model::catalog_key!("provider.sqlite.source.settings"), delivers: &[] };
pub const WAL_SOURCE: Source =
    Source { name: WAL_FILE, reads: culprit_model::catalog_key!("provider.sqlite.source.wal_file"), delivers: &[] };

pub const SOURCES: &[Source] =
    &[CATALOG_SOURCE, STATISTICS_SOURCE, SIZES_SOURCE, SETTINGS_SOURCE, Source::QUERY_LOG, WAL_SOURCE];

const OWNED_COUNT: usize = SOURCES.len() - 1;

pub const ARCHIVE_SOURCES: [&str; OWNED_COUNT] = {
    let mut owned = [""; OWNED_COUNT];
    let mut next = 0;
    let mut index = 0;
    while index < SOURCES.len() {
        let name = SOURCES[index].name;
        // The framework supplies query logs.
        if !same_source_name(name.as_bytes(), QUERY_LOG.as_bytes()) {
            owned[next] = name;
            next += 1;
        }
        index += 1;
    }
    assert!(next == OWNED_COUNT);
    owned
};

const fn same_source_name(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}
