//! How an engine's facts answer for the rows of its table.
use super::AnyRow;

/// An engine's facts, some of which are rows of its table. [`rows_of_reads!`](crate::rows_of_reads) takes the answers from
/// the table, so none of them grows with a new read.
pub trait RowsOfReads {
    /// The row, if a read of the table has such ones. A scan has others.
    fn read_row(&self) -> Option<&dyn AnyRow>;
    fn read_row_mut(&mut self) -> Option<&mut dyn AnyRow>;
    /// What the read calls the sources of such rows. `None` for a fact of a scan.
    fn read_sources(&self) -> Option<&'static [&'static str]>;

    /// Whether the row is whole and has the name of a source of its own read.
    fn is_read_from(&self, source: &str) -> bool {
        self.read_sources().zip(self.read_row()).is_some_and(|(all, row)| all.contains(&source) && row.is_valid_row())
    }

    fn is_read_as(&self, key: &str) -> bool {
        self.read_row().and_then(|row| row.row_key().ok()).is_some_and(|own| own == key)
    }
}

/// Which facts are rows of a read: `impl[Generics] Fact { Kind of path::to::Read, … }`. Each read says the names of its
/// sources in `SOURCES`.
#[macro_export]
macro_rules! rows_of_reads {
    (impl[$($generics:tt)*] $facts:ty { $($kind:ident of $read:ty),* $(,)? }) => {
        impl<$($generics)*> $crate::declared_reads::RowsOfReads for $facts {
            fn read_row(&self) -> Option<&dyn $crate::declared_reads::AnyRow> {
                match self {
                    $(Self::$kind(row) => Some(&**row),)*
                    _ => None,
                }
            }

            fn read_row_mut(&mut self) -> Option<&mut dyn $crate::declared_reads::AnyRow> {
                match self {
                    $(Self::$kind(row) => Some(&mut **row),)*
                    _ => None,
                }
            }

            fn read_sources(&self) -> Option<&'static [&'static str]> {
                match self {
                    $(Self::$kind(_) => Some(<$read>::SOURCES),)*
                    _ => None,
                }
            }
        }
    };
}
