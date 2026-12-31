//! The texts and plans of the plan cache. The statements that cost the server the most come first, and the capture ends
//! with what it has when the time, the pages or the bytes run out, or when the server comes under load.
use super::CacheRecipe;
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::capture_room::{CaptureRoom, PageRoom};
use crate::dataset::{MssqlDataset, PlainSubject, Unscoped, UnscopedRead};
use crate::local_source::Detail;
use crate::plan_cache::definitions::MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES;
use crate::plan_cache::reads::cached_definitions::{
    self,
    listed::{self, Ranking, STATEMENTS_PER_LIST},
};
use crate::plan_cache::runtime::CachedStatementIdentity;
use crate::plan_cache::runtime::CachedStatementLocator;
use crate::plan_capture::PlanInputOrigin;
use crate::plan_capture::cache::{CacheRead, CacheRow, CacheSelection};
use crate::read_sources::query_store::PLAN_CACHE;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, Lacking, OnStandby, OwnRead, PartWithRights, ReadId,
    Recipe, Repeats, WithoutRights,
};
use crate::rights;
use crate::row::{NativeRow, RowError, invalid_data};
use crate::safety::{Admission, DeclaredSql, streams};
use crate::session::{ReadError, SqlServerSession, StreamQuery, StreamTime};
use crate::sql_parameter::limit_parameter;
use culprit_model::{
    Result,
    coverage::{CostliestPart, SourcePart},
    derived_diagnosis::EvidenceUse,
    serialization::json_size,
};
use culprit_protocol::{
    CollectionBudget, DatasetFields, RecipePurpose, TelemetryStream, recipes::RecipeSubject, saved_scan::ScanUse,
};

/// The source is identified before the first list and once more after the last.
const AUTHORITY_AND_RECHECK: u32 = 10;
/// The record around a definition.
const RECORD_BYTES: usize = 1_024;

pub struct CachedDefinitions;

impl DeclaredRecipe for CachedDefinitions {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.cached-definitions"),
        version: 9,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::SERVER_STATE,
        without_rights: WithoutRights::Refused,
        // The statement asks whether the login has it. Without it, nobody learns which columns a table type has.
        parts: &[PartWithRights {
            rights: rights::DEFINITION,
            hides: &[],
            lacks: &[Lacking::Field("current_type_schema")],
        }],
        limit: CaptureLimit::Inclusive(Clone::clone),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, budget| streams::cached_definitions(budget),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        use cached_definitions::fixture::{ranked, recorded};
        let statement = recorded();
        vec![vec![(&["AS statements"], vec![ranked(&statement, 1)]), (&["JOIN @bodies b"], vec![statement])]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "query_plan_hash": "0x0000000000000009", "context": { "source_text_bytes": "232" } })
    }
}

impl OwnRead for CachedDefinitions {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::CachedDefinitions));
    const SOURCES: &'static [&'static str] = &[PLAN_CACHE.id];
    const READER: Reader = Reader::Cache(CacheRead::Definitions);
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for CachedDefinitions {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: &[TelemetryStream::ObjectDefinitions],
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::Standard),
        answered_by: None,
        read_by: ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
    };
}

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
    fn list(&self) -> &[CachedStatementLocator] {
        let rest = &self.ranking.statements[self.asked..];
        &rest[..rest.len().min(STATEMENTS_PER_LIST)]
    }
}

#[async_trait::async_trait]
impl CacheRecipe for CachedDefinitions {
    type Layout = Layout;
    type Row = CacheRow;
    const SOURCE: &'static str = CacheRead::Definitions.source();
    fn require_platform(&self, context: &crate::local_source::Context) -> Result<()> {
        super::require_type_schema(context)
    }
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        budget: &CollectionBudget,
        selected: Option<&CacheSelection>,
    ) -> Result<Option<Self::Layout>> {
        let limits = cached_definitions::Limits::from_budget(budget)?;
        let rows = budget.max_snapshot_rows as usize;
        if selected.is_some() {
            return Err(invalid_data());
        }
        let ranked = reader.query(&listed::ranking_sql(), limit_parameter(rows)?, rows).await;
        let ranking = Ranking::decode(&ranked.map_err(ReadError::into_error)?)?;
        // Each list checks the load of the server and then asks.
        let lists = budget.max_queries.saturating_sub(AUTHORITY_AND_RECHECK) / 2;
        Ok(Some(Layout {
            limits,
            ranking,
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
        if list.is_empty() {
            return Ok(None);
        }
        let parameters = vec![listed::parameter(list)?];
        Ok(Some(StreamQuery { sql: self.query(layout), parameters, row_limit: list.len() * 2 }))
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
    fn records_role() -> bool {
        CacheRead::Definitions.records_role()
    }
    fn counted_statement(row: &mut CacheRow) -> Option<&mut CachedStatementIdentity> {
        row.counted_statement()
    }
    fn observe_batch(&self, _: &[NativeRow], layout: &mut Self::Layout) -> Result<()> {
        layout.pages.begin_batch();
        Ok(())
    }
    fn keep(&self, row: &CacheRow, layout: &mut Self::Layout) -> Result<bool> {
        let CacheRow::Definition(read) = row else { return Err(invalid_data()) };
        let proof = read.evidence.as_ref().map_or(0, |_| MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES);
        let definition = json_size(&read.definition, usize::MAX).map_err(|_| invalid_data())?;
        let bytes = definition + proof + RECORD_BYTES;
        let kept = layout.room.keep_on_page(&mut layout.pages, bytes)?;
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
    fn part(&self, layout: &Self::Layout) -> Option<SourcePart> {
        let Ranking { statements, of } = &layout.ranking;
        let has_all = layout.asked == statements.len() && statements.len() as u64 == *of && !layout.room.is_cut_short();
        (!has_all).then_some(SourcePart::Costliest(CostliestPart { read: layout.kept, of: *of }))
    }
}

#[cfg(test)]
mod tests;
