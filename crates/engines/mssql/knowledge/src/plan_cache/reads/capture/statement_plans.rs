//! The statements that a question names: first their finished runs, all with one query, and then their texts and plans, all
//! with another one. One whose plan is gone is an answer too.
use super::CacheRecipe;
use crate::capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses};
use crate::capture_room::{CaptureRoom, PageRoom};
use crate::dataset::PlainSubject;
use crate::local_source::Detail;
use crate::plan_cache::reads::{cached_definitions::Limits, statement_plans};
use crate::plan_cache::runtime::CachedStatementIdentity;
use crate::plan_cache::runtime::CachedStatementLocator;
use crate::plan_capture::PlanInputOrigin;
use crate::plan_capture::cache::{CacheRead, CacheRow, CacheSelection};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{Cost, DeclaredRecipe, OnStandby, OwnRead, ReadId, Recipe, Repeats, WithoutRights};
use crate::rights;
use crate::row::{NativeRow, RowError, invalid_data};
use crate::safety::{Admission, DeclaredSql, streams};
use crate::session::{SqlServerSession, StreamQuery};
use crate::source_read::{
    MssqlQuestion,
    statement_definitions::{MAX_SELECTED_STATEMENTS, STATEMENT_DEFINITIONS_SOURCE, admits_selection},
};
use culprit_model::{Result, SharedResourceKind, coverage::SourcePart, serialization::json_size};
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::RecipeSubject};
use std::time::Duration;

/// Three questions about the server before and after, two checks of its load, these two, the session's own settings and its
/// state after a statement that took too long.
const MAX_QUERIES: u32 = 12;
const MAX_STATEMENT_MS: u32 = 1_000;
/// The finished runs may take a whole statement's time, and their stop and the check of the session after it take less than
/// a second. So the texts and the plans have as much time as without that statement.
const MAX_TOTAL_MS: u32 = 5_000 + MAX_STATEMENT_MS + 1_000;

pub struct StatementPlans;

impl DeclaredRecipe for StatementPlans {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.statement-definitions"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        rights: rights::SERVER_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(budget),
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(291),
            log_writes: AtMost(0),
            memory_grants: AtMost(0),
            at_high_cpu: None,
            at_busy_disk: None,
        }),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, budget| streams::statement_definitions(budget),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        statement_plans::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "plan": { "source_utf16_bytes": "1886" }, "statement": { "source_utf16_bytes": "142" } })
    }
}

impl OwnRead for StatementPlans {
    const SELECTS: Selects = Selects::Question(MssqlQuestion::StatementDefinitions);
    const SOURCES: &'static [&'static str] = &[STATEMENT_DEFINITIONS_SOURCE];
    const READER: Reader = Reader::Cache(CacheRead::StatementDefinitions);
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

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
    runs: statement_plans::Runs,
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
        let limits = Limits::from_budget(budget)?;
        let time_limit = Duration::from_millis(budget.statement_timeout_ms.into());
        Ok(Some(Layout {
            limits,
            asked: asked.clone(),
            runs: statement_plans::read_runs(reader, asked, time_limit).await?,
            room: CaptureRoom::new(budget.max_snapshot_rows as usize, budget),
            pages: PageRoom::new(budget),
            engine: reader.engine(),
        }))
    }
    fn query(&self, layout: &Self::Layout) -> String {
        statement_plans::sql(&layout.limits)
    }
    fn next(&self, layout: &Self::Layout, _: usize) -> Result<Option<StreamQuery>> {
        let parameters = statement_plans::parameters(&layout.asked)?;
        Ok(Some(StreamQuery { sql: self.query(layout), parameters, row_limit: layout.asked.len() }))
    }
    fn decode(&self, row: &NativeRow, layout: &Self::Layout, _: PlanInputOrigin<'_>) -> Result<CacheRow, RowError> {
        let found = statement_plans::decode(row, &layout.asked, &layout.limits, layout.engine, &layout.runs)?;
        Ok(CacheRow::StatementPlan(Box::new(found)))
    }
    fn records_role() -> bool {
        CacheRead::StatementDefinitions.records_role()
    }
    fn counted_statement(row: &mut CacheRow) -> Option<&mut CachedStatementIdentity> {
        row.counted_statement()
    }
    fn asked_database(&self, row: &NativeRow, layout: &Self::Layout) -> Result<Option<u32>> {
        let place: u32 = crate::row::code(row, "place")?;
        layout.asked.get(place as usize).map(|asked| Some(asked.database_id)).ok_or_else(invalid_data)
    }
    fn answers(selection: &CacheSelection) -> bool {
        selection.answers(CacheRead::StatementDefinitions)
    }
    fn keep(&self, row: &CacheRow, layout: &mut Self::Layout) -> Result<bool> {
        let CacheRow::StatementPlan(found) = row else { return Err(invalid_data()) };
        let bytes = json_size(found, usize::MAX).map_err(|_| invalid_data())?;
        layout.room.keep_on_page(&mut layout.pages, bytes)
    }
    fn part(&self, layout: &Self::Layout) -> Option<SourcePart> {
        layout.room.is_cut_short().then_some(SourcePart::FirstRows { of: None })
    }
}

#[cfg(test)]
mod tests;
