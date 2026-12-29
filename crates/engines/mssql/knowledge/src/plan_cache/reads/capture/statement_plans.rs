//! The statements that a question names, all of them with one query. One whose plan is gone is an answer too.
use super::CacheRecipe;
use crate::capture_room::{CaptureRoom, PageRoom};
use crate::plan_cache::reads::{
    cached_definitions::{Limits, listed},
    statement_plans,
};
use crate::plan_cache::runtime::CachedStatementIdentity;
use crate::plan_cache::runtime::CachedStatementLocator;
use crate::plan_capture::PlanInputOrigin;
use crate::plan_capture::cache::{CacheRead, CacheRow, CacheSelection};
use crate::row::{NativeRow, RowError, invalid_data};
use crate::session::{SqlServerSession, StreamQuery};
use crate::source_read::statement_definitions::{MAX_SELECTED_STATEMENTS, admits_selection};
use culprit_model::{Result, serialization::json_size};
use culprit_protocol::CollectionBudget;

/// Three questions about the server before and after, two checks of its load, this one, and the session's own settings.
const MAX_QUERIES: u32 = 10;
const MAX_STATEMENT_MS: u32 = 1_000;
const MAX_TOTAL_MS: u32 = 5_000;

pub struct StatementPlans;

pub fn budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: MAX_SELECTED_STATEMENTS as u32,
        max_snapshot_rows: MAX_SELECTED_STATEMENTS as u32,
        max_queries: MAX_QUERIES,
        statement_timeout_ms: MAX_STATEMENT_MS,
        total_timeout_ms: MAX_TOTAL_MS,
        ..CollectionBudget::upper_limits()
    })
}

pub struct Layout {
    limits: Limits,
    asked: Vec<CachedStatementLocator>,
    room: CaptureRoom,
    pages: PageRoom,
    engine: culprit_model::Engine,
}

#[async_trait::async_trait]
impl CacheRecipe for StatementPlans {
    type Layout = Layout;
    type Row = CacheRow;
    const SOURCE: &'static str = CacheRead::StatementDefinitions.source();
    fn require_platform(&self, context: &crate::local_source::Context) -> Result<()> {
        super::require_type_schema(context)
    }
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        budget: &CollectionBudget,
        selected: Option<&CacheSelection>,
    ) -> Result<Option<Self::Layout>> {
        let Some(CacheSelection::Statements(asked)) = selected else { return Err(invalid_data()) };
        if !admits_selection(asked.iter()) {
            return Err(invalid_data());
        }
        Ok(Some(Layout {
            limits: Limits::from_budget(budget)?,
            asked: asked.clone(),
            room: CaptureRoom::new(budget.max_snapshot_rows as usize, budget),
            pages: PageRoom::new(budget),
            engine: reader.engine(),
        }))
    }
    fn query(&self, layout: &Self::Layout) -> String {
        statement_plans::sql(&layout.limits)
    }
    fn next(&self, layout: &Self::Layout, _: usize) -> Result<Option<StreamQuery>> {
        let parameters = vec![listed::parameter(&layout.asked)?];
        Ok(Some(StreamQuery { sql: self.query(layout), parameters, row_limit: layout.asked.len() }))
    }
    fn decode(&self, row: &NativeRow, layout: &Self::Layout, _: PlanInputOrigin<'_>) -> Result<CacheRow, RowError> {
        let found = statement_plans::decode(row, &layout.asked, &layout.limits, layout.engine)?;
        Ok(CacheRow::StatementPlan(Box::new(found)))
    }
    fn records_role() -> bool {
        CacheRead::StatementDefinitions.records_role()
    }
    fn counted_statement(row: &mut CacheRow) -> Option<&mut CachedStatementIdentity> {
        row.counted_statement()
    }
    fn answers(selection: &CacheSelection) -> bool {
        selection.answers(CacheRead::StatementDefinitions)
    }
    fn keep(&self, row: &CacheRow, layout: &mut Self::Layout) -> Result<bool> {
        let CacheRow::StatementPlan(found) = row else { return Err(invalid_data()) };
        let bytes = json_size(found, usize::MAX).map_err(|_| invalid_data())?;
        layout.room.keep_on_page(&mut layout.pages, bytes)
    }
    fn is_whole(&self, layout: &Self::Layout) -> bool {
        !layout.room.is_cut_short()
    }
}

#[cfg(test)]
mod tests;
