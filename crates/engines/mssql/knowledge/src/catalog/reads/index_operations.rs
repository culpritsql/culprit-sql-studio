//! One database-scoped native relation supplies scan projections and streamed index observations.
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod layout;
pub mod targeted;
use crate::catalog::index_operations::{MssqlIndexOperations, summary};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::row::{NativeRow, RowError, decode_rows};
use crate::session::SqlServerSession;
use crate::sources::{FORWARDED_FETCHES, INDEX_CONTENTION};
use crate::{
    capture_recipes::{CaptureLimit, limits},
    catalog::{
        capture::{CatalogHeader, CatalogRead, INDEX_OPERATIONS_SOURCE},
        reads::capture::{CatalogCapture, CatalogRecipe},
        sql::CatalogWindow,
    },
    dataset::DatabaseAnalysis,
    platform,
    reads::{Cost, DatasetRead, DeclaredRecipe, PagedRead, Process, ReadId, Recipe, Repeats, Saved, WithoutRights},
    rights,
    safety::{Admission, DeclaredSql, Owner},
    session::Opening,
};
use culprit_model::{Result, Source, coverage::UnreadCount};
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
pub use layout::{Layout, select_sql};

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

pub struct IndexOperations;

impl DeclaredRecipe for IndexOperations {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.index-operations"),
        version: 4,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: platform::CATALOG_EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        // A row whose index the login can't see comes without its name.
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::Source(limits::index_operations),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::EverySeconds(300),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, _| {
                let layouts = Layout::declared_layouts();
                Ok(std::iter::once(Layout::inventory_sql()).chain(layouts.iter().map(select_sql)).collect())
            },
        },
    };
    /// Whether the server has the option for sequential keys.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let with = |sequential| -> Answers {
            vec![(&["AS sequential_option"], vec![fixture::layout_row(sequential, &[])]), (&[], vec![fixture::row()])]
        };
        vec![with(true), with(false)]
    }
}

impl DatasetRead for IndexOperations {
    type Row = MssqlIndexOperations;
    const SAVED: Saved =
        Saved { source: INDEX_OPERATIONS_SOURCE, capture: "index-operational-state", process: Process::IfKnown };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Read(DatabaseAnalysis::IndexCounters);
}

impl PagedRead for IndexOperations {
    type Header = CatalogHeader;
    type Stream = CatalogCapture<Self>;
    fn stream(Opening { budget, host, port, .. }: Opening) -> Self::Stream {
        CatalogCapture::new(Self, budget, host, port)
    }
    fn is_whole(_: &MssqlIndexOperations) -> bool {
        true
    }
}

#[async_trait::async_trait]
impl CatalogRecipe for IndexOperations {
    type Layout = Layout;
    type Row = MssqlIndexOperations;
    const SOURCE: &'static str = Self::SAVED.source;
    const WITHOUT_RIGHTS: WithoutRights = Self::RECIPE.without_rights;
    const LIST: Option<CatalogRead> = None;
    async fn layout<R: SqlServerSession>(&self, reader: &mut R, _budget: &CollectionBudget) -> Result<Layout> {
        Layout::read(reader).await
    }
    fn query(&self, layout: &Layout, _: CatalogWindow) -> String {
        select_sql(layout)
    }
    fn decode(&self, row: &NativeRow, layout: &Layout) -> Result<MssqlIndexOperations, RowError> {
        decode(row, layout)
    }
}

#[cfg(test)]
mod tests;
