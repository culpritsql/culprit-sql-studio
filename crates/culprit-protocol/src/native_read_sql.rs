//! Contracts shared by native read declarations and the wire transport that executes them.

pub trait NativeRow {
    /// Outer absence is an unknown column, inner absence is SQL NULL.
    fn value(&self, column: &str) -> Option<Option<&str>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GenericExplain {
    Native,
    PreparedFallback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogDefinitionKind {
    Columns,
    ForeignKeys,
    Checks,
    UnvalidatedChecks,
    UnvalidatedConstraints,
    Objects,
    Triggers,
    Partitions,
    Statistics,
}
