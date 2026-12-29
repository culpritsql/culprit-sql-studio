//! Every read that SQL Server declares, one row each.
//!
//! A new read is its own file with a `mod` line, and one row here. The file says what the read asks, what it costs, which
//! rights it needs, what is masked and what the server answered once ([`DatasetRead`]). The row gives the read its dataset
//! and its fact. All other lists come from these rows: the datasets, the facts, the recipes, the sources outside the
//! archive, the types that the app gets, and the capture that the host opens.
mod declaration;
mod paged;
mod point;
mod saved;

#[cfg(any(test, feature = "native-test-support"))]
pub use declaration::{Answers, CUSTOMER_VALUE, RECORDED_DATABASE};
pub use declaration::{
    Asked, Cost, DatasetRead, Listed, MaskedText, Process, ReadRow, Recipe, Repeats, Shared, Texts, WithoutRights,
};
pub use paged::{PageOpening, Paged, PagedRead};
pub use point::{Found, Point, PointRead, RowsFrame, one_statement};

pub(crate) use saved::may_hold;

use crate::capture_recipes::CaptureRead;
use crate::dataset::{DatasetFacts, MssqlDataset, Unscoped, UnscopedRead};
use crate::facts::MssqlFact;
use culprit_protocol::{RecipePurpose, scan_sources::ArchiveSources};

/// Hands the table to the macro with this name.
///
/// A row is `Dataset = form read => Fact(row)`. The form is how the rows arrive: all of them at one `point`, or `paged`.
/// Saved captures hold the names of the dataset and of the fact, so a published one keeps both.
macro_rules! every_read {
    ($take:ident) => {
        $take! {
            MissingIndexes = point crate::catalog::reads::missing_indexes::MissingIndexes
                => MssqlMissingIndex(crate::catalog::missing_indexes::MssqlMissingIndexSnapshot);
            IndexOperations = paged crate::catalog::reads::index_operations::IndexOperations
                => MssqlIndexOperations(crate::catalog::index_operations::MssqlIndexOperations);
            StatementGrants = paged crate::plan_cache::reads::grants::StatementGrants
                => MssqlStatementGrants(crate::plan_cache::grants::StatementGrantStatistics);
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
    ($($dataset:ident = $form:ident $read:ty => $fact:ident($row:ty);)*) => {
        /// A row of the table.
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
            // Only a baseline is read again without anybody asking.
            $(assert!(
                matches!(<$read as DatasetRead>::RECIPE.purpose, RecipePurpose::Baseline)
                    == matches!(<$read as DatasetRead>::RECIPE.repeats, Repeats::EverySeconds(_)),
                "a baseline says how often it repeats, and every other read only answers a question"
            );)*
            // Any other rule knows nothing of these rows, so a report would refuse all of them.
            $({
                const FACTS: &DatasetFacts = &<$read as DatasetRead>::FACTS;
                assert!(
                    matches!(FACTS.unscoped, Unscoped::Always(UnscopedRead::NativeMeasurement)),
                    "the declaration of a read says which rows are its own"
                );
            })*
        };

        /// The recipes of the table, in its order.
        pub(crate) const RECIPES: &[CaptureRead] = &[$(CaptureRead::declared::<$read>()),*];

        impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
            /// The row, if a read of the table took it.
            pub(crate) fn read_row(&self) -> Option<&dyn declaration::AnyRow> {
                match self {
                    $(Self::$fact(row) => Some(&**row),)*
                    _ => None,
                }
            }

            pub(crate) fn read_row_mut(&mut self) -> Option<&mut dyn declaration::AnyRow> {
                match self {
                    $(Self::$fact(row) => Some(&mut **row),)*
                    _ => None,
                }
            }

            /// The read that took the row.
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

            pub(crate) const fn facts(self) -> DatasetFacts {
                match self {
                    $(Self::$dataset => <$read as DatasetRead>::FACTS,)*
                }
            }

            pub const fn recipe(self) -> Recipe {
                match self {
                    $(Self::$dataset => <$read as DatasetRead>::RECIPE,)*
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

        /// The datasets of the table, for a `match` that also has others.
        macro_rules! datasets_of_reads {
            () => { $(MssqlDataset::$dataset)|* };
        }
        pub(crate) use datasets_of_reads;

        /// The facts of the table, for a `match` that also has others.
        macro_rules! facts_of_reads {
            () => { $(Self::$fact(_))|* };
        }
        pub(crate) use facts_of_reads;
    };
}
every_read! { declare_reads }

impl DeclaredRead {
    /// What the coverage and the rows of the read are called.
    pub fn source(self) -> &'static str {
        self.recipe().source
    }

    /// What a saved capture calls the read.
    pub fn capture(self) -> &'static str {
        self.recipe().capture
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
