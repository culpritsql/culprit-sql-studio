//! The texts and plans of the plan cache, those of the statements that cost the server the most first. The capture ends
//! with what it has when the time, the pages or the bytes run out, or when the server comes under load.
use super::CacheRecipe;
use crate::capture_room::{CaptureRoom, PageRoom};
use crate::plan_cache::definitions::MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES;
use crate::plan_cache::reads::cached_definitions::{
    self,
    listed::{self, Ranking, STATEMENTS_PER_LIST},
};
use crate::plan_cache::runtime::CachedStatementContext;
use crate::plan_capture::PlanInputOrigin;
use crate::plan_capture::cache::{CacheRead, CacheRow};
use crate::row::{NativeRow, RowError, invalid_data};
use crate::session::{ReadError, SqlServerSession, StreamQuery, StreamTime};
use crate::sql_parameter::limit_parameter;
use culprit_model::{Result, coverage::CostliestPart, serialization::json_size};
use culprit_protocol::CollectionBudget;

/// The source is identified before the first list and once more after the last.
const AUTHORITY_AND_RECHECK: u32 = 10;
/// The record around a definition.
const RECORD_BYTES: usize = 1_024;

pub struct CachedDefinitions;
pub struct Layout {
    limits: cached_definitions::Limits,
    ranking: Ranking,
    /// How many statements of the ranking the finished lists asked for.
    asked: usize,
    kept: u64,
    lists_left: u32,
    room: CaptureRoom,
    pages: PageRoom,
    engine: culprit_model::Engine,
}

impl Layout {
    fn list(&self) -> &[listed::CachedStatementLocator] {
        let rest = &self.ranking.statements[self.asked..];
        &rest[..rest.len().min(STATEMENTS_PER_LIST)]
    }
}

#[async_trait::async_trait]
impl CacheRecipe for CachedDefinitions {
    type Layout = Layout;
    const READ: CacheRead = CacheRead::Definitions;
    fn require_platform(&self, context: &crate::local_source::Context) -> Result<()> {
        if !crate::platform::supports_current_type_schema(context.activity.edition, context.activity.major) {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            ));
        }
        Ok(())
    }
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        budget: &CollectionBudget,
        _selected: Option<&CachedStatementContext>,
    ) -> Result<Option<Self::Layout>> {
        let limits = cached_definitions::Limits::from_budget(budget)?;
        let rows = budget.max_snapshot_rows as usize;
        let ranked = reader.query(&listed::ranking_sql(), limit_parameter(rows)?, rows).await;
        // Each list checks the load of the server and then asks.
        let lists = budget.max_queries.saturating_sub(AUTHORITY_AND_RECHECK) / 2;
        Ok(Some(Layout {
            limits,
            ranking: Ranking::decode(&ranked.map_err(ReadError::into_error)?)?,
            asked: 0,
            kept: 0,
            lists_left: lists.max(1) - 1,
            room: CaptureRoom::new(rows, budget),
            pages: PageRoom::new(budget),
            engine: reader.engine(),
        }))
    }
    fn query(&self, layout: &Self::Layout) -> String {
        listed::list_sql(&layout.limits)
    }
    fn next(&self, layout: &Self::Layout, _: usize) -> Result<Option<StreamQuery>> {
        let list = layout.list();
        Ok((!list.is_empty()).then(|| StreamQuery {
            sql: self.query(layout),
            parameters: vec![listed::parameter(list)],
            row_limit: list.len() * 2,
        }))
    }
    fn decode(
        &self,
        row: &NativeRow,
        layout: &Self::Layout,
        origin: PlanInputOrigin<'_>,
    ) -> Result<CacheRow, RowError> {
        let read = cached_definitions::original(row, &layout.limits, Some(origin), layout.engine)?;
        Ok(CacheRow::Definition(Box::new(read)))
    }
    fn observe_batch(&self, _: &[NativeRow], layout: &mut Self::Layout) -> Result<()> {
        layout.pages.begin_batch();
        Ok(())
    }
    fn keep(&self, row: &CacheRow, layout: &mut Self::Layout) -> Result<bool> {
        let CacheRow::Definition(read) = row else { return Err(invalid_data()) };
        if !layout.room.has_row() {
            return Ok(false);
        }
        let proof = read.evidence.as_ref().map_or(0, |_| MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES);
        let definition = json_size(&read.definition, usize::MAX).map_err(|_| invalid_data())?;
        let bytes = definition + proof + RECORD_BYTES;
        if !layout.pages.has_room(bytes) {
            layout.room.end();
            return Ok(false);
        }
        let kept = layout.room.keep(bytes)?;
        layout.kept += u64::from(kept);
        Ok(kept)
    }
    fn advance(&self, layout: &mut Self::Layout, time: StreamTime, budget: &CollectionBudget) -> bool {
        layout.asked += layout.list().len();
        // A list that needed half of its time could end the capture without an answer the next time.
        let goes_on = !layout.list().is_empty()
            && !layout.room.is_cut_short()
            && layout.lists_left > 0
            && time.statement * 2 <= layout.room.statement_limit()
            && layout.room.has_time(time.left(budget));
        layout.lists_left = layout.lists_left.saturating_sub(1);
        goes_on
    }
    fn part(&self, layout: &Self::Layout) -> Option<CostliestPart> {
        let Ranking { statements, of } = &layout.ranking;
        let read_to_the_end = layout.asked == statements.len() && statements.len() as u64 == *of;
        (!read_to_the_end || layout.room.is_cut_short()).then_some(CostliestPart { read: layout.kept, of: *of })
    }
}

#[cfg(test)]
mod tests;
