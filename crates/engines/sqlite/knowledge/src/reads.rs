//! A declaration describes pure evidence. It does not open a file, run a pragma or settle the session.

use culprit_model::{DatabaseIdentity, DatabaseLocation, EngineOwners, Error, ErrorCode, Result, Source, SourceId, t};
use culprit_protocol::declared_reads::{
    Approval, CheckedRows, ListedRead, OnStandby, Repeats, count_outside_archive, count_when_asked, count_with_checked,
    outside_archive, when_asked, with_checked,
};
use culprit_protocol::recipes::{DeclaredReads, Questions, RecipeSubject};
use culprit_protocol::saved_scan::{ObservedFact, ScanUse};
use culprit_protocol::scan_sources::{ArchiveSources, OptionalSources, ScanSources};
use culprit_protocol::{
    CapturedRead, CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, DatasetFields, EngineTypes,
    RecipePurpose, SourcePartition, collection_selection::CollectionSelection,
};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

use crate::{
    ID,
    evidence::SqliteFact,
    file, invalid,
    own_scans::FileAnalysis,
    selected::{SelectedRow, Selection, captured},
    session::FileSession,
};

mod declaration;
pub use declaration::{FileRead, Recipe, SharedRow};

/// Every read of a file. Nothing else names one.
macro_rules! every_read {
    ($take:ident) => {
        $take! {
            // The datasets that every engine has, and the read that fills one.
            shared {
                Settings = crate::file::settings::Settings;
                Operational = crate::file::operational::Operational;
                Tables = crate::catalog::tables::Tables;
                Indexes = crate::catalog::indexes::Indexes;
                Columns = crate::catalog::columns::Columns;
                ForeignKeys = crate::catalog::foreign_keys::ForeignKeys;
                Objects = crate::catalog::objects::Objects;
                Triggers = crate::catalog::triggers::Triggers;
                Statistics = crate::catalog::statistics::Statistics;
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
    /// What the checks do with its rows.
    pub(crate) read_by: fn() -> ScanUse<FileAnalysis>,
    /// The rows, if a check looks at them as they are.
    pub checked: Option<CheckedRows>,
}
impl Read {
    const fn declared<R: FileRead + DeclaredRead>(dataset: FileDataset, is_own: bool) -> Self {
        let Recipe { id, version, purpose, repeats, approval, on_standby, source, max_rows, sql } = R::RECIPE;
        repeats.assert_fits(purpose, is_own);
        let checked = checked::<R>();
        if let Some(rows) = checked {
            assert!(is_own, "a dataset that every engine has gives no check its rows as they are");
            rows.assert_fits(&[source]);
        }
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
            read_by: || R::READ_BY,
            checked,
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

    /// The rows that a check looks at, each with its place in the scan. `None` if the file has no such source.
    pub fn checked_rows(&self, file: &mut impl FileSession) -> Result<Option<Vec<ObservedFact<SqliteFact>>>> {
        let rows = self.checked.ok_or_else(invalid)?;
        let Some(answer) = self.dataset.scanned(file)? else { return Ok(None) };
        let found = answer.into_iter().map(|row| match row {
            SelectedRow::Own { fact, .. } => rows.observed(fact).ok_or_else(invalid),
            SelectedRow::Setting(_) | SelectedRow::Counters { .. } | SelectedRow::Catalog(_) => Err(invalid()),
        });
        found.collect::<Result<_>>().map(Some)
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

const fn checked<R: FileRead>() -> Option<CheckedRows> {
    let read_by = R::READ_BY;
    let rows = match &read_by {
        ScanUse::Read(FileAnalysis::TheRowItself(rows)) => Some(*rows),
        _ => None,
    };
    // A constant can't drop the list that another answer holds.
    std::mem::forget(read_by);
    rows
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
            return Err(CollectionStop::RowLimit.error());
        }
        Ok(())
    }
}

/// A read with its place in the table. Only the table can write this.
pub(crate) trait Listed: DeclaredRead {
    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<Self::Row>>>;
    fn publish(row: Self::Row, published: &mut Vec<SelectedRow>) -> Result<()>;
}

/// The rows of a read for a scan, which knows its file and its time itself. `None` if the file has no such source.
fn scanned<Read: Listed>(file: &mut impl FileSession) -> Result<Option<Vec<SelectedRow>>> {
    let Some(rows) = <Read as Listed>::rows(file)? else { return Ok(None) };
    if rows.len() > Read::READ.max_rows as usize {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut published = Vec::new();
    for row in rows {
        if !Read::valid_row(&row) {
            return Err(invalid());
        }
        Read::publish(row, &mut published)?;
    }
    Ok(Some(published))
}

macro_rules! declare_reads {
    (
        shared { $($shared:ident = $shared_read:ty;)* }
        own { $($own:ident = $own_read:ty => $fact:ident($own_row:ty);)* }
    ) => {
        /// Every read of a file, in the order of the table.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
        #[serde(rename_all = "kebab-case")]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
        pub enum FileDataset { $($shared,)* $($own,)* }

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
                    $(Self::$shared => DatasetFields::$shared,)*
                    $(Self::$own => DatasetFields::Native(SqliteDataset::$own.into()),)*
                }
            }

            pub(crate) fn captured(
                self,
                file: &mut impl FileSession,
                database: &DatabaseIdentity,
                budget: &CollectionBudget,
            ) -> Result<Selection> {
                match self {
                    $(Self::$shared => captured::<$shared_read>(file, database, budget),)*
                    $(Self::$own => captured::<$own_read>(file, database, budget),)*
                }
            }

            /// The rows as a scan reads them.
            pub(crate) fn scanned(self, file: &mut impl FileSession) -> Result<Option<Vec<SelectedRow>>> {
                match self {
                    $(Self::$shared => scanned::<$shared_read>(file),)*
                    $(Self::$own => scanned::<$own_read>(file),)*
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
            pub fn example(self) -> &'static str {
                match self {
                    $(Self::$shared => <$shared_read as FileRead>::EXAMPLE,)*
                    $(Self::$own => <$own_read as FileRead>::EXAMPLE,)*
                }
            }

            /// What only this read makes of its example.
            #[cfg(any(test, feature = "native-test-support"))]
            pub fn saves(self) -> serde_json::Value {
                match self {
                    $(Self::$shared => <$shared_read as FileRead>::saves(),)*
                    $(Self::$own => <$own_read as FileRead>::saves(),)*
                }
            }
        }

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
                fn rows(file: &mut impl FileSession) -> Result<Option<Vec<<Self as EngineTypes>::Row>>> {
                    <Self as FileRead>::rows(file)
                }
                fn publish(row: <Self as EngineTypes>::Row, published: &mut Vec<SelectedRow>) -> Result<()> {
                    published.extend(SharedRow::publish(row));
                    Ok(())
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
                fn rows(file: &mut impl FileSession) -> Result<Option<Vec<$own_row>>> {
                    <Self as FileRead>::rows(file)
                }
                fn publish(row: $own_row, published: &mut Vec<SelectedRow>) -> Result<()> {
                    let source = <Self as FileRead>::RECIPE.source;
                    let key = culprit_protocol::declared_reads::ReadRow::key(&row)?;
                    published.push(SelectedRow::Own { source, key, fact: SqliteFact::$fact(Box::new(row)) });
                    Ok(())
                }
            }
        )*

        pub const READS: &[Read] = &[
            $(<$shared_read as DeclaredRead>::READ,)*
            $(<$own_read as DeclaredRead>::READ,)*
        ];

        /// Only a read of SQLite's own can give a check its rows.
        const CHECKED: &[Option<CheckedRows>] = &[$(<$own_read as DeclaredRead>::READ.checked),*];

        culprit_protocol::rows_of_reads! { impl[] SqliteFact { $($fact of $own_read),* } }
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

/// Every source that a scan reads: those below, and those of the reads whose rows a check looks at.
pub const SOURCES: &[Source] = &with_checked::<{ count_with_checked(SCANNED, CHECKED) }>(SCANNED, CHECKED);

const SCANNED: &[Source] = &[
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
