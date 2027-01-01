//! One database-scoped native relation supplies scan projections and streamed index observations.
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod layout;
pub mod targeted;
use crate::catalog::index_operations::{MssqlIndexOperations, summary};
use crate::row::{NativeRow, RowError, decode_rows};
use crate::session::SqlServerSession;
use crate::sources::{FORWARDED_FETCHES, INDEX_CONTENTION};
use crate::{
    capture_recipes::{CaptureLimit, limits},
    catalog::{
        capture::INDEX_OPERATIONS_SOURCE,
        reads::capture::{CatalogRecipe, ObjectsOf, statements},
        sql::CatalogWindow,
    },
    dataset::DatabaseAnalysis,
    platform,
    reads::{Cost, DatasetRead, DeclaredRecipe, OnStandby, Process, ReadId, Recipe, Repeats, Saved, WithoutRights},
    rights,
    safety::{Admission, DeclaredSql, Owner},
};
use culprit_model::{GrammarProfile, Result, Source, coverage::UnreadCount};
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
pub use layout::{Layout, select_sql};
#[cfg(any(test, feature = "native-test-support"))]
use {super::capture::fixture::recording, crate::reads::Answers};

pub fn decode(row: &NativeRow, layout: &Layout) -> Result<MssqlIndexOperations, RowError> {
    MssqlIndexOperations::decode(row, layout.counters())
}

pub const MAX_APPLICATION_ROWS: usize = 10_000;
pub struct ApplicationRead {
    pub summary: summary::Summary,
    unread_counts: Vec<UnreadCount>,
}
impl ApplicationRead {
    /// One statement answers for two sources of a scan. A gap belongs to the one that shows its counter.
    pub fn unread_counts(&self, source: &Source) -> Vec<UnreadCount> {
        let owner = |gap: &UnreadCount| match gap.column.as_str() {
            "forwarded_fetch_count" => &FORWARDED_FETCHES,
            _ => &INDEX_CONTENTION,
        };
        self.unread_counts.iter().filter(|gap| owner(gap).name == source.name).cloned().collect()
    }
}
pub async fn application<R: SqlServerSession>(reader: &mut R) -> Result<ApplicationRead> {
    let layout = Layout::read(reader).await?.for_application();
    let rows = super::bounded_rows(reader, &select_sql(&layout), MAX_APPLICATION_ROWS).await?;
    let mut unread_counts = Vec::new();
    let decoded = decode_rows(&rows, &mut unread_counts, |row| decode(row, &layout))?;
    Ok(ApplicationRead { summary: summary::summarize(&decoded)?, unread_counts })
}

/// The function costs the same for one table as for all of them.
const OBJECTS: ObjectsOf = ObjectsOf::TABLES_AND_VIEWS.in_parts_of(500);

pub struct IndexOperations;

impl DeclaredRecipe for IndexOperations {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.index-operations"),
        version: 6,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: platform::CATALOG_EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::Source(limits::index_operations),
        cost: Cost::ApprovedUnmeasured(
            "from 2,000 tables on it stops at its limit, so the cost of a whole answer isn't known",
        ),
        repeats: Repeats::EverySeconds(300),
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, budget| Ok(statements::<Self>(budget)),
        },
    };
    /// Whether the server has the option for sequential keys.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let with = |sequential| -> Answers {
            let mut answers = recording(fixture::row());
            answers.insert(0, (&["AS sequential_option"], vec![fixture::layout_row(sequential, &[])]));
            answers
        };
        vec![with(true), with(false)]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "index": "ix_Orders", "object": "Orders" })
    }
}

impl DatasetRead for IndexOperations {
    type Row = MssqlIndexOperations;
    const SAVED: Saved =
        Saved { source: INDEX_OPERATIONS_SOURCE, capture: "index-operational-state", process: Process::IfKnown };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Read(DatabaseAnalysis::IndexCounters);
}

#[async_trait::async_trait]
impl CatalogRecipe for IndexOperations {
    type Layout = Layout;
    type Row = MssqlIndexOperations;
    const LIST: ObjectsOf = OBJECTS;
    fn layouts(_: &CollectionBudget) -> Vec<Layout> {
        Layout::declared_layouts().into()
    }
    fn layout_sql() -> Vec<String> {
        vec![Layout::inventory_sql()]
    }
    async fn layout<R: SqlServerSession>(reader: &mut R, _: &CollectionBudget) -> Result<Layout> {
        Layout::read(reader).await
    }
    fn query(layout: &Layout, window: CatalogWindow) -> String {
        layout::window_sql(layout, window)
    }
    fn decode(row: &NativeRow, layout: &Layout, _: &GrammarProfile) -> Result<MssqlIndexOperations, RowError> {
        decode(row, layout)
    }
    fn is_whole(_: &MssqlIndexOperations) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
