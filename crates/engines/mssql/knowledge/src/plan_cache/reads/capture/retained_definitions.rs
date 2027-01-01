use super::CacheRecipe;
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::dataset::PlainSubject;
use crate::local_source::Detail;
use crate::plan_cache::reads::retained_definitions;
use crate::plan_cache::runtime::CachedStatementContext;
use crate::plan_cache::runtime::CachedStatementIdentity;
use crate::plan_capture::PlanInputOrigin;
use crate::plan_capture::cache::{CacheRead, CacheRow, CacheSelection, RETAINED_PLANS_SOURCE};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Cost, DeclaredRecipe, Lacking, OnStandby, OwnRead, PartWithRights, ReadId, Recipe, Repeats, WithoutRights,
};
use crate::rights;
use crate::row::{NativeRow, RowError, invalid_data};
use crate::safety::{Admission, DeclaredSql, streams};
use crate::session::SqlServerSession;
use crate::sql_parameter::SqlParameter;
use crate::sql_parameter::limit_parameter;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{Result, SharedResourceKind};
use culprit_mssql_portable::Handle;
use culprit_protocol::CollectionBudget;
use culprit_protocol::CollectionStop;
use culprit_protocol::{DatasetFields, RecipePurpose, recipes::RecipeSubject};

pub struct RetainedPlans;

impl DeclaredRecipe for RetainedPlans {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.retained-plans"),
        version: 11,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::SERVER_STATE,
        without_rights: WithoutRights::Refused,
        // The statement asks whether the login has it. Without it, nobody learns which columns a table type has.
        parts: &[PartWithRights {
            rights: rights::DEFINITION,
            hides: &[],
            lacks: &[Lacking::Field("current_type_schema")],
        }],
        limit: CaptureLimit::Inclusive(bounded_budget),
        cost: Cost::ApprovedUnmeasured(
            "two measurements found the planted plan in only a few runs, so the cost of a whole answer isn't known",
        ),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, budget| streams::retained_plans(budget),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        retained_definitions::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "batch_plan": { "source_utf16_bytes": "314" } })
    }
}

impl OwnRead for RetainedPlans {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::RetainedPlans);
    const SOURCES: &'static [&'static str] = &[RETAINED_PLANS_SOURCE];
    const READER: Reader = Reader::Cache(CacheRead::RetainedPlans);
    /// About a server it answers only which plans one of its requests used.
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Database;
}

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
                SqlParameter::Integer(context.database_id.into()),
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
    fn asked_database(&self, _: &NativeRow, layout: &Self::Layout) -> Result<Option<u32>> {
        Ok(layout.selection.as_ref().map(|context| context.database_id))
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

#[cfg(test)]
mod tests;
