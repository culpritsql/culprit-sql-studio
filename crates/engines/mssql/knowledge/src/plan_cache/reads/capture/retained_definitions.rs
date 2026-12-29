use super::CacheRecipe;
use crate::plan_cache::reads::retained_definitions;
use crate::plan_cache::runtime::CachedStatementContext;
use crate::plan_cache::runtime::CachedStatementIdentity;
use crate::plan_capture::PlanInputOrigin;
use crate::plan_capture::cache::{CacheRead, CacheRow, CacheSelection};
use crate::row::{NativeRow, RowError, invalid_data};
use crate::session::SqlServerSession;
use crate::sql_parameter::SqlParameter;
use crate::sql_parameter::limit_parameter;
use culprit_model::Result;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_mssql_portable::Handle;
use culprit_protocol::CollectionBudget;
use culprit_protocol::CollectionStop;
pub struct RetainedPlans;
const MAX_RETAINED_STATEMENTS: u32 = 64;
// A boxed/MI read uses three initial and three final authority projections, versus two and one on Azure SQL.
// Layout, two admission checks, one payload stream and binding check complete twelve reader calls.
// The same caller total also reserves the owned session SET; stricter callers cannot spend that slot twice.
const MAX_SOURCE_QUERIES: u32 = 13;
const MAX_STATEMENT_MS: u32 = 1_000;
const MAX_SOURCE_MS: u32 = 5_000;
const MAX_PAGE_BYTES: u32 = 4 * 1024 * 1024;
const MAX_TOTAL_BYTES: u32 = 64 * 1024 * 1024;
const MAX_PLAN_BYTES: u32 = 2 * 1024 * 1024;

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: MAX_RETAINED_STATEMENTS,
        max_snapshot_rows: MAX_RETAINED_STATEMENTS,
        max_queries: MAX_SOURCE_QUERIES,
        statement_timeout_ms: MAX_STATEMENT_MS,
        total_timeout_ms: MAX_SOURCE_MS,
        page_bytes: MAX_PAGE_BYTES,
        total_bytes: MAX_TOTAL_BYTES,
        max_plan_bytes: MAX_PLAN_BYTES,
        max_sql_bytes: crate::plan_cache::reads::actual::retained::MAX_STATEMENT_BYTES as u32,
        ..CollectionBudget::upper_limits()
    })
}
pub struct Layout {
    native: retained_definitions::Layout,
    bindings: crate::plan_cache::reads::relational_inputs::Bindings,
    selection: Option<CachedStatementContext>,
    engine: culprit_model::Engine,
}
#[async_trait::async_trait]
impl CacheRecipe for RetainedPlans {
    type Layout = Layout;
    type Row = CacheRow;
    const SOURCE: &'static str = CacheRead::RetainedPlans.source();
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        budget: &CollectionBudget,
        selected: Option<&CacheSelection>,
    ) -> Result<Option<Self::Layout>> {
        Ok(retained_definitions::layout(reader, budget).await?.map(|native| Layout {
            native,
            bindings: Default::default(),
            selection: match selected {
                Some(CacheSelection::Plan(context)) => Some(context.as_ref().clone()),
                Some(CacheSelection::Statements(_)) | None => None,
            },
            engine: reader.engine(),
        }))
    }
    fn query(&self, layout: &Self::Layout) -> String {
        retained_definitions::acquisition_sql_for(&layout.native, layout.selection.is_some())
    }
    fn parameters(&self, layout: &Self::Layout, limit: usize) -> Result<Vec<SqlParameter>> {
        let mut parameters = limit_parameter(limit)?;
        if let Some(context) = &layout.selection {
            let named = |handle: &Handle| {
                handle.for_the_server().map(|handle| SqlParameter::Text(handle.into())).ok_or_else(invalid_data)
            };
            parameters.extend([
                named(&context.identity.plan_handle)?,
                named(&context.identity.sql_handle)?,
                SqlParameter::Integer(context.identity.statement_start_bytes.into()),
                SqlParameter::Integer(context.identity.statement_end_bytes.into()),
            ]);
        }
        Ok(parameters)
    }
    fn decode(
        &self,
        row: &NativeRow,
        layout: &Self::Layout,
        origin: PlanInputOrigin<'_>,
    ) -> Result<CacheRow, RowError> {
        let context = crate::plan_cache::reads::cached_statements::context_in(row, layout.engine.grammar())?;
        if layout.selection.as_ref().is_some_and(|selected| !selected.matches_locator(&context)) {
            return Err(CollectionStop::SourceChanged.error().into());
        }
        let admitted = layout.bindings.contains(&context);
        let mut read =
            retained_definitions::decode_original(row, &layout.native, admitted.then_some(origin), layout.engine)
                .map_err(|failure| failure.error)?;
        if !admitted {
            read.definition.batch_plan.payload =
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
            read.definition.module_parameters = None;
            read.definition.current_type_schema = None;
        }
        Ok(CacheRow::Retained(Box::new(read)))
    }
    fn records_role() -> bool {
        CacheRead::RetainedPlans.records_role()
    }
    fn counted_statement(row: &mut CacheRow) -> Option<&mut CachedStatementIdentity> {
        row.counted_statement()
    }
    fn answers(selection: &CacheSelection) -> bool {
        selection.answers(CacheRead::RetainedPlans)
    }
    fn observe_batch(&self, rows: &[NativeRow], layout: &mut Self::Layout) -> Result<()> {
        layout.bindings.observe(rows)
    }
    async fn recheck<R: SqlServerSession>(&self, reader: &mut R, layout: &Self::Layout) -> Result<()> {
        layout.bindings.require_verified(reader).await
    }
}
