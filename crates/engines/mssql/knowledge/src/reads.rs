//! Every read that SQL Server declares, one row each.
//!
//! A new read is its own file with a `mod` line, and one row here. The file says what the read asks, what it costs, which
//! rights it needs, what is masked and what the server answered once ([`DeclaredRecipe`], [`DatasetRead`]). The row gives
//! the read its dataset and its fact. All other lists come from these rows: the datasets, the facts, the recipes, the
//! sources outside the archive, the types that the app gets, and the capture that the host opens.
//!
//! The form says how the rows arrive: all of them at one `point`, or `paged`. A read that fits no form is among the `own`
//! ones. It declares the same, but somebody has to write its capture and everything that its form would have given it
//! ([`OwnRead`]).
mod declaration;
mod own;
mod paged;
mod point;
mod saved;

#[cfg(any(test, feature = "native-test-support"))]
pub use declaration::{Answers, CUSTOMER_VALUE, RECORDED_DATABASE, Tried};
pub use declaration::{
    Asked, Cost, DatasetRead, DeclaredRecipe, Listed, MaskedText, Process, ReadId, ReadRow, Recipe, Repeats, Saved,
    Shared, Texts, WithoutRights,
};
pub use own::{Captures, CapturesOf, FillsDataset, OwnRead};
pub use paged::{PageOpening, Paged, PagedRead, PagesOfOneOwner};
pub use point::{Found, Point, PointRead, Proof, RowsFrame, one_statement};

pub(crate) use saved::may_hold;

use crate::capture_recipes::CaptureRead;
use crate::dataset::{DatasetFacts, MssqlDataset};
use crate::facts::MssqlFact;
use culprit_protocol::scan_sources::ArchiveSources;

/// Hands the table to the macro with this name.
///
/// A row is `Dataset = form read => Fact(row)`. Saved captures hold the names of the dataset and of the fact, so a published
/// one keeps both. An `own` read can have more than one fact, or none here if other engines have it too. A read that fills a
/// `shared` dataset, of another read or of every engine, has the same and no name for it.
macro_rules! every_read {
    ($take:ident) => {
        $take! {
            forms {
                MissingIndexes = point crate::catalog::reads::missing_indexes::MissingIndexes
                    => MssqlMissingIndex(crate::catalog::missing_indexes::MssqlMissingIndexSnapshot);
                IndexOperations = paged crate::catalog::reads::index_operations::IndexOperations
                    => MssqlIndexOperations(crate::catalog::index_operations::MssqlIndexOperations);
                StatementGrants = paged crate::plan_cache::reads::grants::StatementGrants
                    => MssqlStatementGrants(crate::plan_cache::grants::StatementGrantStatistics);
                MemoryFailures = point crate::memory_failures::reads::MemoryFailures
                    => MssqlOutOfMemory(crate::memory_failures::MssqlOutOfMemoryObservation);
            }
            own {
                BackupHistory = crate::backup_history::reads::BackupHistory
                    => MssqlBackupHistory(crate::backup_history::MssqlBackupHistoryObservation);
            }
            shared {}
        }
    };
}
pub(crate) use every_read;

/// Opens or checks a read without knowing which one it is.
pub trait ReadVisitor {
    type Output;
    fn point<R: PointRead>(self) -> Self::Output;
    fn paged<R: PagedRead>(self) -> Self::Output;
}

macro_rules! declare_reads {
    (
        forms { $($dataset:ident = $form:ident $read:ty => $fact:ident($row:ty);)* }
        own { $($own:ident = $own_read:ty => $($own_fact:ident($own_row:ty)),*;)* }
        shared { $($shared_read:ty => $($shared_fact:ident($shared_row:ty)),*;)* }
    ) => {
        /// A read that has one of the forms.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum DeclaredRead {
            $($dataset,)*
        }

        impl DeclaredRead {
            /// In the order of the table.
            pub const ALL: &[Self] = &[$(Self::$dataset),*];

            pub fn visit<V: ReadVisitor>(self, visitor: V) -> V::Output {
                match self {
                    $(Self::$dataset => visitor.$form::<$read>(),)*
                }
            }
        }

        $(
            impl Listed for $read {
                const NAME: DeclaredRead = DeclaredRead::$dataset;
                const DATASET: MssqlDataset = MssqlDataset::$dataset;
                fn into_fact<Request, Source, Row>(row: Self::Row) -> MssqlFact<Request, Source, Row> {
                    MssqlFact::$fact(Box::new(row))
                }
            }
        )*

        const _: () = {
            $(<$read as DeclaredRecipe>::RECIPE.is_sound();)*
            $(assert!($form::is_sound::<$read>(), "its form can't read what the recipe asks for");)*
            $(<$own_read as DeclaredRecipe>::RECIPE.is_sound();)*
            $(<$shared_read as DeclaredRecipe>::RECIPE.is_sound();)*
        };

        /// The recipes of the table, in its order.
        pub(crate) const RECIPES: &[CaptureRead] = &[
            $(CaptureRead::declared::<$read>(),)*
            $(CaptureRead::own::<$own_read>(),)*
            $(CaptureRead::own::<$shared_read>(),)*
        ];

        /// What only the tests ask the reads of the table.
        #[cfg(any(test, feature = "native-test-support"))]
        pub const TRIED: &[Tried] = &[
            $(Tried::read::<$read>(),)*
            $(Tried::read::<$own_read>(),)*
            $(Tried::read::<$shared_read>(),)*
        ];

        impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
            /// The row, if its read is in the table.
            pub(crate) fn read_row(&self) -> Option<&dyn declaration::AnyRow> {
                match self {
                    $(Self::$fact(row) => Some(&**row),)*
                    $($(Self::$own_fact(row) => Some(&**row),)*)*
                    $($(Self::$shared_fact(row) => Some(&**row),)*)*
                    _ => None,
                }
            }

            pub(crate) fn read_row_mut(&mut self) -> Option<&mut dyn declaration::AnyRow> {
                match self {
                    $(Self::$fact(row) => Some(&mut **row),)*
                    $($(Self::$own_fact(row) => Some(&mut **row),)*)*
                    $($(Self::$shared_fact(row) => Some(&mut **row),)*)*
                    _ => None,
                }
            }

            /// Where the row says that it has a customer's text, also if this one has none there.
            #[cfg(any(test, feature = "native-test-support"))]
            pub fn masked_places(&self) -> Vec<&'static str> {
                self.read_row().map(|row| row.places()).unwrap_or_default()
            }

            /// What the read calls the rows that it takes, if it's in the table.
            pub(crate) fn read_sources(&self) -> Option<&'static [&'static str]> {
                match self {
                    $(Self::$fact(_) => Some(DeclaredRead::$dataset.recipe().sources),)*
                    $($(Self::$own_fact(_) => Some(<$own_read as OwnRead>::SOURCES),)*)*
                    $($(Self::$shared_fact(_) => Some(<$shared_read as OwnRead>::SOURCES),)*)*
                    _ => None,
                }
            }

            /// The read that took the row, if it has a form.
            pub fn declared_read(&self) -> Option<DeclaredRead> {
                match self {
                    $(Self::$fact(_) => Some(DeclaredRead::$dataset),)*
                    _ => None,
                }
            }
        }

        impl DeclaredRead {
            pub const fn dataset(self) -> MssqlDataset {
                match self {
                    $(Self::$dataset => MssqlDataset::$dataset,)*
                }
            }

            fn facts(self) -> DatasetFacts {
                match self {
                    $(Self::$dataset => $form::facts::<$read>(),)*
                }
            }

            const fn saved(self) -> Saved {
                match self {
                    $(Self::$dataset => <$read as DatasetRead>::SAVED,)*
                }
            }

            /// The read that fills the dataset.
            pub(crate) const fn of(dataset: MssqlDataset) -> Option<Self> {
                match dataset {
                    $(MssqlDataset::$dataset => Some(Self::$dataset),)*
                    _ => None,
                }
            }
        }

        /// What the reads of the table say about the dataset that they fill.
        pub(crate) fn facts_of(dataset: MssqlDataset) -> Option<DatasetFacts> {
            match dataset {
                $(MssqlDataset::$dataset => Some(DeclaredRead::$dataset.facts()),)*
                $(MssqlDataset::$own => Some(<$own_read as FillsDataset>::CAPTURES.facts()),)*
                _ => None,
            }
        }

        /// How often a collector reads the dataset by itself.
        pub(crate) fn repeats_every(dataset: MssqlDataset) -> Option<u32> {
            match dataset {
                $(MssqlDataset::$dataset => <$read as DeclaredRecipe>::RECIPE.repeats.seconds(),)*
                $(MssqlDataset::$own => <$own_read as DeclaredRecipe>::RECIPE.repeats.seconds(),)*
                _ => None,
            }
        }

        /// The datasets of the table, for a `match` that also has others.
        macro_rules! datasets_of_reads {
            () => { $(MssqlDataset::$dataset)|* $(| MssqlDataset::$own)* };
        }
        pub(crate) use datasets_of_reads;

        /// The facts of the table, for a `match` that also has others.
        macro_rules! facts_of_reads {
            () => { $(Self::$fact(_))|* $($(| Self::$own_fact(_))*)* $($(| Self::$shared_fact(_))*)* };
        }
        pub(crate) use facts_of_reads;
    };
}
every_read! { declare_reads }

impl DeclaredRead {
    /// What the read declares, as every other recipe says it.
    pub const fn recipe(self) -> &'static CaptureRead {
        &RECIPES[self as usize]
    }

    /// What the coverage and the rows of the read are called.
    pub fn source(self) -> &'static str {
        self.saved().source
    }

    /// What a saved capture calls the read.
    pub fn capture(self) -> &'static str {
        self.saved().capture
    }
}

/// The sources of the table that the archive has no place for, after those that no read of the table has.
pub(crate) const fn outside_archive<const N: usize>(
    others: &[&'static str],
    archive: ArchiveSources,
) -> [&'static str; N] {
    let mut sources = [""; N];
    let mut count = 0;
    while count < others.len() {
        sources[count] = others[count];
        count += 1;
    }
    let mut read = 0;
    while read < RECIPES.len() {
        let source = RECIPES[read].sources[0];
        if !archive.accounts_for(source) {
            sources[count] = source;
            count += 1;
        }
        read += 1;
    }
    assert!(count == N, "count_outside_archive counts the same sources");
    sources
}

pub(crate) const fn count_outside_archive(archive: ArchiveSources) -> usize {
    let mut count = 0;
    let mut read = 0;
    while read < RECIPES.len() {
        if !archive.accounts_for(RECIPES[read].sources[0]) {
            count += 1;
        }
        read += 1;
    }
    count
}

#[cfg(test)]
mod tests;
