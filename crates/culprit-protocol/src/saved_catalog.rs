//! What an engine reads back from the saved captures of its catalog.
//!
//! The host picks the captures that belong to one database and one time, and checks them. The engine says what their rows
//! mean, and whether they fit together.

use crate::{
    CollectionTarget, DatasetFields, ProjectedCatalog,
    own_rows::FactOwner,
    synthesis_catalog::{CatalogPolicy, coverage::CatalogCoverage},
};
use culprit_model::{
    GenericSection, Result,
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    coverage::StateSourceCoverage,
    native_counters::NativeCounterSet,
};

/// Under which names the checks learn that a read of the catalog is complete.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CatalogSources {
    /// Those that the read itself names. A live scan names the same ones.
    AsRead,
    /// Those that every engine shares.
    Shared,
}

pub enum SavedCatalogRow<'a, Own> {
    Definition(&'a NativeCatalogDefinition),
    /// A definition with what the server counted on it.
    Measured(&'a NativeCatalogCounters),
    Counters(&'a NativeCounterSet),
    Own(&'a Own),
}

impl<Own> Clone for SavedCatalogRow<'_, Own> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Own> Copy for SavedCatalogRow<'_, Own> {}

/// One capture of the catalog.
pub struct CatalogRead<'a, Own: FactOwner> {
    pub target: &'a CollectionTarget,
    pub dataset: DatasetFields<Own::Dataset>,
    pub observed_until: &'a str,
    pub sources: &'a [StateSourceCoverage],
    /// In the order of the capture. `None` is a row that this dataset can't have.
    pub rows: Vec<Option<SavedCatalogRow<'a, Own>>>,
    /// Whether every row of the capture is here.
    pub complete: bool,
}

/// Each row in the order of the capture. `None` where the row has another form than the one asked for.
impl<'a, Own: FactOwner> CatalogRead<'a, Own> {
    fn rows_as<T>(
        &self,
        wanted: impl Fn(SavedCatalogRow<'a, Own>) -> Option<T> + Clone,
    ) -> impl Iterator<Item = Option<T>> + Clone {
        self.rows.iter().map(move |row| row.and_then(&wanted))
    }

    pub fn definitions(&self) -> impl Iterator<Item = Option<&'a NativeCatalogDefinition>> + Clone {
        self.rows_as(|row| if let SavedCatalogRow::Definition(row) = row { Some(row) } else { None })
    }

    pub fn measured(&self) -> impl Iterator<Item = Option<&'a NativeCatalogCounters>> + Clone {
        self.rows_as(|row| if let SavedCatalogRow::Measured(row) = row { Some(row) } else { None })
    }

    pub fn counters(&self) -> impl Iterator<Item = Option<&'a NativeCounterSet>> + Clone {
        self.rows_as(|row| if let SavedCatalogRow::Counters(row) = row { Some(row) } else { None })
    }

    pub fn own(&self) -> impl Iterator<Item = Option<&'a Own>> + Clone {
        self.rows_as(|row| if let SavedCatalogRow::Own(row) = row { Some(row) } else { None })
    }
}

/// An option of a table that another capture knows, with the position of the table among all that were read. `None` is an
/// option of a table that nobody read.
pub type TableOption = Option<(usize, String)>;

pub type ProjectedCatalogOf<Own> = ProjectedCatalog<<Own as SavedCatalog>::Table, <Own as SavedCatalog>::Index>;

/// Every engine answers all of it. There is no default, because a catalog that nobody can read must say so.
pub trait SavedCatalog: FactOwner {
    const POLICY: CatalogPolicy;
    const SOURCES: CatalogSources;
    type Table;
    type Index;
    /// What one capture leaves for the next. The indexes come last, because they name columns.
    type Reading: Default;

    /// Whether a capture of the partitions has every partition of its tables.
    fn has_every_partition(partitions: &CatalogRead<'_, Self>) -> bool;
    /// Whether these captures saw the same tables. If not, somebody changed one in between.
    fn saw_the_same_tables(reads: &[CatalogRead<'_, Self>]) -> bool;
    /// `None` if no check knows what this capture is about.
    fn project(reading: &mut Self::Reading, read: &CatalogRead<'_, Self>) -> Result<Option<ProjectedCatalogOf<Self>>>;
    /// What all the captures say together. `all_trusted` means that the server trusts every constraint in them.
    fn finish<Dataset: PartialEq>(
        reading: Self::Reading,
        coverage: &mut CatalogCoverage<DatasetFields<Dataset>>,
        all_trusted: bool,
    ) -> Vec<TableOption>;
    /// The capture as a table for a person. `None` if the reports have another place for it.
    fn section(read: &CatalogRead<'_, Self>) -> Result<Option<GenericSection>>;
}
