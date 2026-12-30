//! A declaration describes pure evidence. It does not open a file, run a pragma or settle the session.

use culprit_model::{DatabaseIdentity, DatabaseLocation, EngineOwners, Error, ErrorCode, Result, Source, SourceId, t};
use culprit_protocol::declared_reads::{
    Approval, ListedRead, OnStandby, Repeats, count_outside_archive, count_when_asked, outside_archive, when_asked,
};
use culprit_protocol::recipes::{DeclaredReads, Questions, RecipeSubject};
use culprit_protocol::saved_scan::ScanUse;
use culprit_protocol::scan_sources::{ArchiveSources, OptionalSources, ScanSources};
use culprit_protocol::{
    CapturedRead, CollectionBudget, CollectionSubject, CollectionTarget, DatasetFields, EngineTypes, RecipePurpose,
    SourcePartition, collection_selection::CollectionSelection,
};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

use crate::{
    ID, catalog,
    evidence::SqliteFact,
    file,
    file::FilePragma,
    invalid,
    selected::{Captured, FileObservation, SelectedRow, captured},
    session::Session,
};

mod declaration;
pub use declaration::{FileRead, Recipe, SharedRow};

/// Every read of a file. Nothing else names one.
macro_rules! every_read {
    ($take:ident) => {
        $take! {
            // Not declared by a type of their own yet: recipe ID and version, purpose, source, row, its check, published
            // rows, statements after the clock.
            rest {
                Settings: "sqlite.settings", 1, Baseline, FILE_SOURCE, file::PragmaRow, |r: &file::PragmaRow| r.value().is_ok(), 6, &FilePragma::SQL;
                Operational: "sqlite.operational", 1, Baseline, FILE_SOURCE, file::FileHealth, file::FileHealth::is_valid, 1, &FilePragma::SQL;
                Tables: "sqlite.tables", 1, Investigation, SCHEMA_SOURCE, catalog::SchemaRow, |r: &catalog::SchemaRow| r.is_valid() && r.kind == catalog::ObjectKind::Table, 10_000, &[catalog::TABLES_WITH_KEYS];
                Indexes: "sqlite.indexes", 1, Investigation, SCHEMA_SOURCE, catalog::IndexRow, catalog::IndexRow::is_valid, 10_000, &[catalog::SCHEMA, catalog::INDEXES, catalog::INDEX_KEYS];
                Columns: "sqlite.columns", 1, Investigation, SCHEMA_SOURCE, catalog::ColumnRow, catalog::ColumnRow::is_valid, 25_000, &[catalog::SCHEMA, catalog::COLUMNS];
                ForeignKeys: "sqlite.foreign-keys", 1, Investigation, SCHEMA_SOURCE, catalog::ForeignKeyRow, catalog::ForeignKeyRow::is_valid, 10_000, &[catalog::SCHEMA, catalog::FOREIGN_KEYS];
                Objects: "sqlite.objects", 1, Investigation, SCHEMA_SOURCE, catalog::SchemaRow, catalog::SchemaRow::is_valid, 10_000, &[catalog::SCHEMA];
                Triggers: "sqlite.triggers", 1, Investigation, SCHEMA_SOURCE, catalog::SchemaRow, |r: &catalog::SchemaRow| r.is_valid() && r.kind == catalog::ObjectKind::Trigger, 10_000, &[catalog::SCHEMA];
                Statistics: "sqlite.statistics", 1, Investigation, STAT_SOURCE, catalog::Stat1Row, catalog::Stat1Row::is_valid, 10_000, &[catalog::SCHEMA_CONTAINS, catalog::STATISTICS];
            }
            // The datasets that every engine has, and the read that fills one.
            shared {
                Sequences = crate::catalog::sequences::Sequences;
            }
            // The datasets that only SQLite has. Then the fact that holds one row: `Dataset = path::Read => Fact(path::Row);`
            own {
            }
        }
    };
}
pub(crate) use every_read;

pub const CATALOG: &str = culprit_model::coverage::sources::CATALOG;
pub const STATISTICS: &str = culprit_model::coverage::sources::STATISTICS;
pub const SIZES: &str = culprit_model::coverage::sources::SIZES;
pub const SETTINGS: &str = culprit_model::coverage::sources::SETTINGS;
pub const QUERY_LOG: &str = "query log";
pub const WAL_FILE: &str = "wal_file";
pub const FOREIGN_KEY_CHECK: &str = "foreign-key-check";
pub const SCHEMA_SOURCE: &str = "sqlite_schema";
pub const STAT_SOURCE: &str = "sqlite_stat1";
pub const FILE_SOURCE: &str = "sqlite-file-metadata";
pub const SEQUENCE_SOURCE: &str = "sqlite_sequence";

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

/// One selected read of a file: what a host registers and what the capture may send and publish.
pub struct Read {
    pub id: &'static str,
    pub version: u32,
    pub purpose: RecipePurpose,
    pub dataset: FileDataset,
    pub source: &'static str,
    /// The most rows that a capture publishes.
    pub max_rows: u32,
    pub(crate) sql: &'static [&'static str],
    pub repeats: Repeats,
    pub approval: Approval<Infallible>,
    pub on_standby: OnStandby,
    /// What the checks do with its rows. `None` if the read has no type of its own yet.
    pub(crate) read_by: Option<fn() -> ScanUse<Infallible>>,
}
impl Read {
    const fn declared<R: FileRead + DeclaredRead>(dataset: FileDataset, is_own: bool) -> Self {
        let Recipe { id, version, purpose, repeats, approval, on_standby, source, max_rows, sql } = R::RECIPE;
        repeats.assert_fits(purpose, is_own);
        Self {
            id: id.name(),
            version,
            purpose,
            dataset,
            source,
            max_rows,
            sql,
            repeats,
            approval,
            on_standby,
            read_by: Some(|| R::READ_BY),
        }
    }

    const fn listed(&'static self) -> ListedRead {
        ListedRead {
            id: self.id,
            purpose: self.purpose,
            on_standby: self.on_standby,
            subjects: &[RecipeSubject::Database],
            sources: std::slice::from_ref(&self.source),
        }
    }

    /// Every statement that the capture may send. The file's clock dates the rows before and after the read.
    pub fn statements(&self) -> impl Iterator<Item = &'static str> {
        std::iter::once(file::CLOCK_SQL).chain(self.sql.iter().copied())
    }

    pub fn source_id(&self) -> Result<SourceId> {
        SourceId::parse(self.source)
    }

    /// The caller has already set the deadline for the held session. Only published rows
    /// count against this declaration, while the driver accounts for every native row.
    pub fn publication_budget(&self, native: &CollectionBudget) -> Result<CollectionBudget> {
        native.validate()?;
        let upper = CollectionBudget::upper_limits();
        Ok(native.intersection(&CollectionBudget {
            page_rows: self.max_rows.min(upper.page_rows),
            max_snapshot_rows: self.max_rows,
            ..upper
        }))
    }

    /// A selected capture must identify the original file incarnation. A scan alone need not.
    pub fn require_file(&self, database: &DatabaseIdentity, source: &str) -> Result<()> {
        if FileScope::matches_file(database) && database.incarnation.is_some() && self.source == source {
            Ok(())
        } else {
            Err(invalid())
        }
    }

    pub fn validate_scope(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
        coverage: &[&str],
    ) -> Result<()> {
        if *partition != SourcePartition::Target || coverage != [self.source] {
            return Err(invalid());
        }
        self.require_file(target.database().ok_or_else(invalid)?, source)
    }

    pub fn from_snapshot<Native: PartialEq + From<SqliteDataset>>(
        dataset: &DatasetFields<Native>,
    ) -> Option<&'static Self> {
        READS.iter().find(|read| read.dataset.recorded() == *dataset)
    }

    pub fn select<Native: PartialEq + From<SqliteDataset>, Row, Target, Focus, Execution>(
        subject: &CollectionSubject,
        selection: &CollectionSelection<Native, Row, Target, Focus, Execution>,
    ) -> Result<&'static Self> {
        subject.require_database()?;
        let unsupported = || Error::new(ErrorCode::Unsupported, t!("collection.unsupported"));
        let CollectionSelection::Snapshot { dataset, input: None } = selection else {
            return Err(unsupported());
        };
        Self::from_snapshot(dataset).ok_or_else(unsupported)
    }
}

pub trait DeclaredRead: EngineTypes<Scope = FileScope, Target = FileScope, Dataset = FileDataset> {
    const READ: Read;
    const SOURCES: &'static [&'static str] = &[Self::READ.source];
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
        if read.rows.len() > Self::READ.publication_budget(budget)?.max_snapshot_rows as usize {
            return Err(culprit_protocol::CollectionStop::RowLimit.error());
        }
        Ok(())
    }
}

/// A read with its place in the table. Only the table can write this.
pub(crate) trait Listed: DeclaredRead {
    fn rows(file: &mut impl Session) -> Result<Option<Vec<Self::Row>>>;
    fn publish(row: Self::Row) -> Result<SelectedRow>;
}

macro_rules! declare_reads {
    (
        rest { $($name:ident: $id:literal, $version:literal, $purpose:ident, $source:expr, $row:ty, $check:expr, $limit:literal, $sql:expr;)* }
        shared { $($shared:ident = $shared_read:ty;)* }
        own { $($own:ident = $own_read:ty => $fact:ident($own_row:ty);)* }
    ) => {
        /// Every read of a file, in the order of the table.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
        #[serde(rename_all = "kebab-case")]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
        pub enum FileDataset { $($name,)* $($shared,)* $($own,)* }

        /// The datasets that only SQLite has.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
        #[serde(rename_all = "kebab-case")]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
        pub enum SqliteDataset { $($own,)* }

        impl SqliteDataset {
            pub fn read(self) -> &'static Read {
                match self { $(Self::$own => FileDataset::$own.read(),)* }
            }
        }

        impl FileDataset {
            pub fn read(self) -> &'static Read { &READS[self as usize] }

            /// The name under which a saved capture records this dataset.
            pub fn recorded<Native: From<SqliteDataset>>(self) -> DatasetFields<Native> {
                match self {
                    $(Self::$name => DatasetFields::$name,)*
                    $(Self::$shared => DatasetFields::$shared,)*
                    $(Self::$own => DatasetFields::Native(SqliteDataset::$own.into()),)*
                }
            }

            /// `None` if the read has no type of its own yet.
            pub(crate) fn captured(
                self,
                file: &mut impl Session,
                database: &DatabaseIdentity,
                budget: &CollectionBudget,
            ) -> Option<Result<Captured>> {
                match self {
                    $(Self::$shared => Some(captured::<$shared_read>(file, database, budget)),)*
                    $(Self::$own => Some(captured::<$own_read>(file, database, budget)),)*
                    _ => None,
                }
            }

            /// Whether such a row is one of this read.
            pub(crate) fn holds(self, fact: &SqliteFact) -> bool {
                match (self, fact) {
                    $((Self::$own, SqliteFact::$fact(_)) => true,)*
                    _ => false,
                }
            }

            /// Fills an empty file, so that this read finds something there.
            #[cfg(any(test, feature = "native-test-support"))]
            pub fn example(self) -> Option<&'static str> {
                match self {
                    $(Self::$shared => Some(<$shared_read as FileRead>::EXAMPLE),)*
                    $(Self::$own => Some(<$own_read as FileRead>::EXAMPLE),)*
                    _ => None,
                }
            }
        }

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
                    id: $id, version: $version, purpose: RecipePurpose::$purpose, dataset: FileDataset::$name,
                    source: $source, max_rows: $limit, sql: $sql,
                    repeats: match RecipePurpose::$purpose {
                        RecipePurpose::Baseline => Repeats::AsForEveryEngine,
                        _ => Repeats::WhenAsked,
                    },
                    approval: Approval::NotYet("not measured yet"),
                    on_standby: OnStandby::Answers,
                    read_by: None,
                };
                fn valid_row(row: &Self::Row) -> bool { ($check)(row) }
            }
        )*

        $(
            impl EngineTypes for $shared_read {
                type Row = <$shared_read as FileRead>::Row;
                type Scope = FileScope;
                type Target = FileScope;
                type Dataset = FileDataset;
            }
            impl DeclaredRead for $shared_read {
                const READ: Read = Read::declared::<Self>(FileDataset::$shared, false);
                fn valid_row(row: &<Self as EngineTypes>::Row) -> bool { SharedRow::is_valid(row) }
            }
            impl Listed for $shared_read {
                fn rows(file: &mut impl Session) -> Result<Option<Vec<<Self as EngineTypes>::Row>>> {
                    <Self as FileRead>::rows(file)
                }
                fn publish(row: <Self as EngineTypes>::Row) -> Result<SelectedRow> {
                    Ok(SharedRow::publish(row))
                }
            }
        )*

        $(
            impl EngineTypes for $own_read {
                type Row = $own_row;
                type Scope = FileScope;
                type Target = FileScope;
                type Dataset = FileDataset;
            }
            impl DeclaredRead for $own_read {
                const READ: Read = Read::declared::<Self>(FileDataset::$own, true);
                fn valid_row(row: &$own_row) -> bool { culprit_protocol::declared_reads::ReadRow::is_valid(row) }
            }
            impl Listed for $own_read {
                fn rows(file: &mut impl Session) -> Result<Option<Vec<$own_row>>> {
                    <Self as FileRead>::rows(file)
                }
                fn publish(row: $own_row) -> Result<SelectedRow> {
                    let source = <Self as FileRead>::RECIPE.source;
                    let key = culprit_protocol::declared_reads::ReadRow::key(&row)?;
                    Ok(SelectedRow::Own { source, key, fact: SqliteFact::$fact(Box::new(row)) })
                }
            }
        )*

        pub const READS: &[Read] = &[
            $($name::READ,)*
            $(<$shared_read as DeclaredRead>::READ,)*
            $(<$own_read as DeclaredRead>::READ,)*
        ];

        culprit_protocol::rows_of_reads! { impl[] SqliteFact { $($fact of $own_read),* } }

        /// The typed rows of one capture. They are absent when the file has no such source.
        pub(crate) enum ReadRows { $($name(Option<Vec<$row>>)),* }
        impl ReadRows {
            /// Whether the source applies to this file.
            pub(crate) fn validate(self, observation: &FileObservation<'_>) -> Result<bool> {
                match self {
                    $(Self::$name(rows) => Ok(observation.validate::<$name>(rows)?.is_some()),)*
                }
            }
        }
    };
}
every_read! { declare_reads }

/// What every read of the table says to everybody.
pub const LISTED: [ListedRead; READS.len()] = {
    let mut listed = [READS[0].listed(); READS.len()];
    let mut at = 1;
    while at < listed.len() {
        listed[at] = READS[at].listed();
        at += 1;
    }
    listed
};

/// Whether one of SQLite's declared reads has a source with this name.
pub fn has_source(name: &str) -> bool {
    READS.iter().any(|read| read.source == name)
}

pub const CATALOG_SOURCE: Source = Source {
    name: CATALOG,
    reads: culprit_model::catalog_key!("provider.sqlite.source.catalog"),
    delivers: &[culprit_model::Capability::TableStats],
    needs: &[],
};
pub const STATISTICS_SOURCE: Source = Source {
    name: STATISTICS,
    reads: culprit_model::catalog_key!("provider.sqlite.source.planner_statistics"),
    delivers: &[culprit_model::Capability::Statistics],
    needs: &[],
};
pub const SIZES_SOURCE: Source = Source {
    name: SIZES,
    reads: culprit_model::catalog_key!("provider.sqlite.source.sizes"),
    delivers: &[],
    needs: &[],
};
pub const SETTINGS_SOURCE: Source = Source {
    name: SETTINGS,
    reads: culprit_model::catalog_key!("provider.sqlite.source.settings"),
    delivers: &[],
    needs: &[],
};
pub const WAL_SOURCE: Source = Source {
    name: WAL_FILE,
    reads: culprit_model::catalog_key!("provider.sqlite.source.wal_file"),
    delivers: &[],
    needs: &[],
};
pub const FOREIGN_KEY_CHECK_SOURCE: Source = Source {
    name: FOREIGN_KEY_CHECK,
    reads: culprit_model::catalog_key!("provider.sqlite.source.foreign_key_check"),
    delivers: &[],
    needs: &[],
};

pub const SOURCES: &[Source] = &[
    CATALOG_SOURCE,
    STATISTICS_SOURCE,
    SIZES_SOURCE,
    SETTINGS_SOURCE,
    Source::QUERY_LOG,
    WAL_SOURCE,
    FOREIGN_KEY_CHECK_SOURCE,
];

/// What a host registers for SQLite. A file has no login, so no read needs a right.
pub const DECLARED_READS: DeclaredReads = DeclaredReads {
    sources: SOURCES,
    rights: |_| &[],
    questions: Questions {
        unasked: &[(
            "No case is ever opened about a file. A scan reads its schema, and so does a schedule that names the read.",
            &when_asked::<{ count_when_asked(&LISTED) }>(&LISTED),
        )],
        ..Questions::NONE
    },
};

/// The host accounts for the application query log.
const ARCHIVE: ArchiveSources =
    ArchiveSources { scan: SOURCES, independent: &[Source::QUERY_LOG.name], additional: &[] };

pub const SCAN_SOURCES: ScanSources = ScanSources {
    described: SOURCES,
    archive: &ARCHIVE.names::<{ ARCHIVE.count() }>(),
    others: &outside_archive::<{ count_outside_archive(&LISTED, &ARCHIVE) }>(&LISTED, &ARCHIVE),
    retained_plans: None,
    query_history: None,
    optional: OptionalSources {
        request_memory: &[Source::CURRENT_REQUEST_MEMORY.name],
        native_failures: &[],
        shared_resources: &[Source::SHARED_RESOURCE_DETAILS.name],
        own: &[],
    },
    in_app: &[],
};

#[cfg(test)]
mod tests;
