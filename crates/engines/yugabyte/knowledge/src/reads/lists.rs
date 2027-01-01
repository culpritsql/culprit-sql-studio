//! The lists of what a database has, one statement each.
pub mod check_constraints;
pub mod columns;
pub mod foreign_keys;
pub mod indexes;
pub mod local_tablets;
pub mod objects;
pub mod partitions;
pub mod retained_plans;
pub mod settings;
pub mod statistics;
pub mod tables;
pub mod triggers;

use super::declaration::{Asked, DeclaredRecipe, ListRead, TELEMETRY, Whose, WithoutRows};
use crate::{
    family::catalog::{CatalogRow, DefinitionKind, DefinitionRead, DefinitionText},
    paged_capture::PageRow,
};
use culprit_model::Result;
use culprit_protocol::{
    CollectionBudget,
    text_query::{ArrayParameter, Row},
};

/// The session's own setup, two three-query identity bounds, and one list. A database with more tables or indexes than this
/// keeps those with the lowest OIDs, and the capture says how many there are.
///
/// On a node of 2026.1, the session and its two questions who the server is cost 0.3 s of CPU, and 2,000 tables with 6,000
/// indexes 0.1 s more for the tables and 0.3 s for the indexes. Such a list took up to 0.5 s of the second that it may
/// take. With many more, it runs out of its time and the read fails, because a set that is joined has no first rows.
const CATALOG_LIMIT: CollectionBudget = CollectionBudget { max_snapshot_rows: 10_000, max_queries: 8, ..TELEMETRY };

/// Why no collector asks for a list of definitions by itself.
const FOR_A_SCAN: &str = "Only a scan compares the schema.";

/// A list of definitions that both engines of the family read with the same statement. Their texts stay on the server.
pub trait DefinitionList: DeclaredRecipe {
    const KIND: DefinitionKind;
}

pub struct Definition {
    kind: DefinitionKind,
    row: CatalogRow,
}

impl From<Definition> for PageRow {
    fn from(Definition { kind, row }: Definition) -> Self {
        Self::Catalog(kind, row)
    }
}

impl<Read: DefinitionList> ListRead for Read {
    type Row = Definition;
    const WHOSE: Whose = Whose::Database;
    const WITHOUT_ROWS: WithoutRows = WithoutRows::NoneThere;
    const ALL_ROWS: Option<fn(&Row) -> Result<u64>> = None;

    fn sql(asked: &Asked<'_>) -> Result<String> {
        Ok(definitions::<Self>(asked).sql(asked.rows))
    }

    fn parameter() -> Option<ArrayParameter> {
        None
    }

    fn decode(row: &Row, asked: &Asked<'_>) -> Result<Definition> {
        Ok(Definition { kind: Self::KIND, row: definitions::<Self>(asked).decode(row)? })
    }
}

fn definitions<Read: DefinitionList>(asked: &Asked<'_>) -> DefinitionRead {
    DefinitionRead::new(Read::KIND, asked.server.compatibility, DefinitionText::Withheld)
}
