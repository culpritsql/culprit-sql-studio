//! What an engine reads back from the saved captures of its catalog.
//!
//! The host picks the captures that belong to one database and one time, and checks them. The engine says what their rows
//! mean, and whether they fit together.

mod history;
pub use history::{CatalogChange, CatalogFamily, ChangedObject, CompareCatalog};

use crate::{
    CollectionTarget, DatasetFields, ProjectedCatalog,
    own_rows::FactOwner,
    synthesis_catalog::{CatalogPolicy, coverage::CatalogCoverage},
};
use culprit_model::{
    GenericSection, Result,
    catalog::{CatalogExpression, IndexStat, NativeCatalogCounters, NativeCatalogDefinition, TableStat},
    coverage::StateSourceCoverage,
    native_counters::NativeCounterSet,
    plan::DefinitionPayload,
};
use std::collections::BTreeSet;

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

/// What the rows of a capture are for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CatalogUse {
    /// A check compares them. It can't do that with an object whose text is withheld, so the object counts as not read.
    Judged,
    /// A person reads them. An object whose text is withheld is still there, and `?` stands for the text.
    Shown,
}

impl CatalogUse {
    /// `None` leaves the object out.
    pub fn text(self, expression: &CatalogExpression) -> Option<String> {
        match &expression.payload {
            DefinitionPayload::Available { text, .. } => Some(text.clone()),
            _ => self.withheld(),
        }
    }

    /// For an object that is known to have a text, but not which.
    pub fn withheld(self) -> Option<String> {
        (self == Self::Shown).then(|| "?".into())
    }
}

/// One capture of the catalog.
pub struct CatalogRead<'a, Own: FactOwner> {
    pub target: &'a CollectionTarget,
    pub used: CatalogUse,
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

/// Rows of one capture, by their positions.
#[derive(Default)]
pub struct ChangedRows {
    /// About something that was changed between the captures. Nothing is said about them.
    pub changed: BTreeSet<usize>,
    /// About a table that was gone when the read of this list ended. Without them the list is whole. Only an engine with
    /// [`ListedTable::InOwnFacts`](crate::synthesis_catalog::ListedTable::InOwnFacts) finds them here.
    pub gone: BTreeSet<usize>,
}

/// What somebody changed between the captures, as their rows show it.
pub enum ChangedInBetween {
    /// Nothing that the rows show.
    Nothing,
    /// In each capture, the rows that don't fit the others.
    Rows(Vec<ChangedRows>),
    /// The captures are about different databases, so none of them belongs to another.
    Database,
}

/// An option of a table that another capture knows, with the position of the table among all that were read. `None` is an
/// option of a table that nobody read.
pub type TableOption = Option<(usize, String)>;

pub type ProjectedCatalogOf<Own> = ProjectedCatalog<<Own as SavedCatalog>::Table, <Own as SavedCatalog>::Index>;

/// What the captures of `Own` say about its catalog. An engine that saves its catalog answers all of it for its own facts.
/// One that doesn't says so with [`NoSavedCatalog`].
pub trait SavedCatalog<Own: FactOwner = Self> {
    const POLICY: CatalogPolicy;
    const SOURCES: CatalogSources;
    /// Optional comparison of a single structural dataset across scans.
    const HISTORY: Option<CompareCatalog<Own>>;
    type Table;
    type Index;
    /// What one capture leaves for the next. The indexes come last, because they name columns.
    type Reading: Default;

    /// Whether a capture of the partitions has every partition of its tables.
    fn has_every_partition(partitions: &CatalogRead<'_, Own>) -> bool;
    /// What isn't the same in all of these captures. The host doesn't hand in such a row, and keeps all the others.
    fn changed_in_between(reads: &[CatalogRead<'_, Own>]) -> ChangedInBetween;
    /// `None` if no check knows what this capture is about.
    fn project(
        reading: &mut Self::Reading,
        read: &CatalogRead<'_, Own>,
    ) -> Result<Option<ProjectedCatalog<Self::Table, Self::Index>>>;
    /// What all the captures say together. `all_trusted` means that the server trusts every constraint in them.
    fn finish<Dataset: PartialEq>(
        reading: Self::Reading,
        coverage: &mut CatalogCoverage<DatasetFields<Dataset>>,
        all_trusted: bool,
    ) -> Vec<TableOption>;
    /// The capture as a table for a person. `None` if the reports have another place for it.
    fn section(read: &CatalogRead<'_, Own>) -> Result<Option<GenericSection>>;
}

/// For an engine that saves no captures of its catalog.
pub struct NoSavedCatalog;

impl<Own: FactOwner> SavedCatalog<Own> for NoSavedCatalog {
    const POLICY: CatalogPolicy = CatalogPolicy::NOTHING_SAVED;
    const SOURCES: CatalogSources = CatalogSources::Shared;
    const HISTORY: Option<CompareCatalog<Own>> = None;
    type Table = TableStat;
    type Index = IndexStat;
    type Reading = ();

    fn has_every_partition(_: &CatalogRead<'_, Own>) -> bool {
        false
    }

    fn changed_in_between(_: &[CatalogRead<'_, Own>]) -> ChangedInBetween {
        ChangedInBetween::Nothing
    }

    fn project((): &mut (), _: &CatalogRead<'_, Own>) -> Result<Option<ProjectedCatalog<TableStat, IndexStat>>> {
        Ok(None)
    }

    fn finish<Dataset: PartialEq>(
        (): (),
        _: &mut CatalogCoverage<DatasetFields<Dataset>>,
        _: bool,
    ) -> Vec<TableOption> {
        Vec::new()
    }

    fn section(_: &CatalogRead<'_, Own>) -> Result<Option<GenericSection>> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::CatalogUse;
    use culprit_model::{
        catalog::CatalogExpression,
        plan::{DefinitionPayload, PayloadUnavailable},
    };

    #[test]
    fn a_withheld_text_leaves_a_mark_for_a_person_and_nothing_for_a_check() {
        let withheld = CatalogExpression {
            native_sha256: None,
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized },
        };
        assert_eq!(CatalogUse::Shown.text(&withheld).as_deref(), Some("?"));
        assert_eq!(CatalogUse::Judged.text(&withheld), None);
    }
}
