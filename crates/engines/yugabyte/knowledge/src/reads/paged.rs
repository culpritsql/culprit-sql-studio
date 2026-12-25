//! YSQL page selection, bounded decoding, and final identity evidence on one admitted source.
use super::native::{
    self,
    metadata::{self, Metadata},
    schema, statements as counters,
};
use super::recipes::{Registration, Route};
use crate::{
    family::{
        statement_history::{CounterEpoch, StatementRead, StatementRecord},
        statement_selection::{MAX_LISTED, listed_within},
    },
    paged_capture::{PageHeader, PageRead as Recipe, PageRow},
    probe::Probe,
    statements::{RELATION_COLUMNS_SQL, TRUSTED_EXTENSION_FUNCTION_SQL},
};
use culprit_model::{Engine, Error, ErrorCode, MeasurementScope, Result, t};
use culprit_protocol::{
    CatalogDefinitionKind, CollectionBudget, CollectionStop, SnapshotRecheck, SnapshotScope, SourcePartition,
    text_query::{ArrayParameter, NoticeRead, Row, check_declaration_limit},
};
use std::convert::Infallible;

/// Every node keeps its own statements, and only the most expensive ones of a full node fit into a capture.
pub(super) const STATEMENTS_LIMIT: CollectionBudget =
    CollectionBudget { max_snapshot_rows: MAX_LISTED, ..CollectionBudget::upper_limits() };

fn partition(recipe: Recipe, meta: &Metadata) -> Result<SourcePartition> {
    if counts_statements(recipe) {
        return meta
            .completed_action_context(meta)
            .map(|context| context.partition)
            .ok_or_else(|| CollectionStop::SourceUnavailable.error());
    }
    Ok(SourcePartition::Target)
}

/// How many rows of the node a read takes. Only statements share a record with others.
fn row_limit(recipe: Recipe, budget: &CollectionBudget) -> usize {
    let rows = if recipe == Recipe::Statements { listed_within(budget) } else { budget.max_snapshot_rows };
    rows as usize
}

fn counts_statements(recipe: Recipe) -> bool {
    matches!(recipe, Recipe::Statements | Recipe::Definitions)
}

/// Column statistics leave out the tables that the login can't read. The read checks that there are none.
fn needs_visibility(recipe: Recipe) -> bool {
    matches!(recipe, Recipe::Schema(schema::Kind::Catalog(CatalogDefinitionKind::Statistics)))
}

/// The statement of the pages, and the questions that the read asks before it can write that statement.
pub(super) fn statements(read: &Registration, server: &Probe) -> Result<Vec<String>> {
    let Route::Snapshot(recipe) = read.route else { return Err(native::invalid()) };
    let mut statements = vec![];
    if needs_visibility(recipe) {
        statements.push(crate::family::catalog::statistics_visibility_sql());
    }
    let layout = if counts_statements(recipe) {
        statements.extend([TRUSTED_EXTENSION_FUNCTION_SQL.into(), RELATION_COLUMNS_SQL.into()]);
        Some(counters::Layout::known(server)?)
    } else {
        None
    };
    let grammar = culprit_yugabyte_portable::PROFILE.grammar();
    if let Some(layout) = layout.as_ref().filter(|_| recipe == Recipe::Statements) {
        statements.push(layout.survey(server, listed_within(&read.limit)));
        let condition = layout.0.declared_condition()?;
        statements.push(query(recipe, server, Some(layout), Some(&condition), &read.limit, grammar)?);
    }
    statements.push(query(recipe, server, layout.as_ref(), None, &read.limit, grammar)?);
    Ok(statements)
}

fn query(
    recipe: Recipe,
    probe: &Probe,
    layout: Option<&counters::Layout>,
    listed: Option<&str>,
    budget: &CollectionBudget,
    grammar: &culprit_model::GrammarProfile,
) -> Result<String> {
    // Between the survey and the read another statement can exceed it. It mustn't end a read that is full.
    let limit = row_limit(recipe, budget) + usize::from(listed.is_none());
    match recipe {
        Recipe::Statements | Recipe::Definitions => layout.ok_or_else(native::invalid)?.query(
            probe,
            matches!(recipe, Recipe::Definitions),
            listed,
            limit,
            budget.max_sql_bytes as usize,
            grammar,
        ),
        Recipe::Schema(kind) => Ok(schema::query(kind, probe, limit)),
        Recipe::Plans => native::plans::query(probe, limit, budget.max_plan_bytes as usize),
    }
}

fn decode(recipe: Recipe, row: &Row, meta: &Metadata, budget: &CollectionBudget) -> Result<PageRow> {
    match recipe {
        Recipe::Schema(kind) => schema::decode(kind, row, meta, budget.max_snapshot_rows as usize + 1),
        Recipe::Plans => native::plans::decode(row, meta, budget.max_plan_bytes as usize).map(PageRow::RetainedPlan),
        Recipe::Statements => {
            // These rows share a record, see `PageCapture::decode`.
            Err(native::invalid())
        }
        Recipe::Definitions => counters::definition(row, meta).map(PageRow::StatementDefinition),
    }
}

pub struct PageQuery {
    pub sql: String,
    pub parameter: Option<ArrayParameter>,
    pub limit: usize,
}

struct Baseline {
    metadata: Metadata,
    layout: Option<counters::Layout>,
    /// The condition for a place in the read, if the node has more statements than it lists.
    listed: Option<String>,
    notices: u64,
}

pub struct PageCapture {
    host: String,
    port: u16,
    owner: Engine,
    recipe: Recipe,
    budget: CollectionBudget,
    baseline: Option<Baseline>,
    rows_read: usize,
    /// Only for the statement counters.
    statements: Option<StatementRead>,
}
impl PageCapture {
    pub fn new(host: String, port: u16, owner: Engine, recipe: Recipe, budget: CollectionBudget) -> Self {
        Self { host, port, owner, recipe, budget, baseline: None, rows_read: 0, statements: None }
    }

    async fn visible(&self, reader: &mut impl NoticeRead) -> Result<bool> {
        if !needs_visibility(self.recipe) {
            return Ok(true);
        }
        crate::family::catalog::statistics_visible(move |sql, limit| async move { reader.query(&sql, limit).await })
            .await
    }

    pub async fn describe(&mut self, reader: &mut impl NoticeRead) -> Result<PageHeader> {
        if self.baseline.is_some() || self.owner.id() != culprit_yugabyte_portable::ID {
            return Err(native::invalid());
        }
        let meta = metadata::read(reader, &self.host, self.port).await?;
        if !self.visible(reader).await? {
            return Err(Error::new(ErrorCode::PermissionDenied, t!("collection.invalid_source")));
        }
        let layout = if counts_statements(self.recipe) {
            Some(counters::Layout::read(reader, &meta, self.owner.spec()).await?)
        } else {
            None
        };
        let selection = match &layout {
            Some(layout) if self.recipe == Recipe::Statements => {
                layout.selection(reader, &meta.probe, listed_within(&self.budget)).await?
            }
            _ => None,
        };
        let notices = reader.notices();
        if notices != 0 {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let description = PageHeader {
            read: self.recipe,
            target: meta.database.clone(),
            partition: partition(self.recipe, &meta)?,
            node: meta.node.clone(),
            database_oid: meta.probe.oid,
            version: meta.probe.version.clone(),
            observed_from: meta.probe.now.clone(),
            owner: self.owner,
            max_sql_bytes: self.budget.max_sql_bytes as usize,
        };

        let (listed, surveyed) = selection.map(|chosen| (chosen.condition, chosen.all)).unzip();
        self.statements = layout
            .as_ref()
            .filter(|_| self.recipe == Recipe::Statements)
            .map(|layout| StatementRead::new(layout.0.selected_work(), MeasurementScope::Node, None, surveyed));
        self.baseline = Some(Baseline { metadata: meta, layout, listed, notices });
        Ok(description)
    }

    pub fn request(&self) -> Result<PageQuery> {
        let before = self.baseline.as_ref().ok_or_else(native::invalid)?;
        let sql = query(
            self.recipe,
            &before.metadata.probe,
            before.layout.as_ref(),
            before.listed.as_deref(),
            &self.budget,
            self.owner.grammar(),
        )?;
        let parameter = matches!(self.recipe, Recipe::Schema(schema::Kind::Settings)).then(|| {
            let names = crate::settings::READ.names();
            ArrayParameter::Text(names.map(str::to_owned).collect())
        });
        Ok(PageQuery { sql, parameter, limit: row_limit(self.recipe, &self.budget) + 1 })
    }

    /// The records of these rows. `last` says that no more rows follow.
    pub fn decode(&mut self, rows: &[Row], last: bool) -> Result<Vec<PageRow>> {
        let before = self.baseline.as_ref().ok_or_else(native::invalid)?;
        if matches!(self.recipe, Recipe::Statements | Recipe::Definitions | Recipe::Schema(schema::Kind::Catalog(_))) {
            self.rows_read = self.rows_read.checked_add(rows.len()).ok_or_else(native::invalid)?;
            check_declaration_limit(self.rows_read, self.budget.max_snapshot_rows as usize)?;
        }
        if let Some(read) = &mut self.statements {
            let layout = before.layout.as_ref().ok_or_else(native::invalid)?;
            let samples =
                rows.iter().map(|row| counters::counters(row, layout, &before.metadata)).collect::<Result<_>>()?;
            // The collector doesn't compare two reads of a node yet, so each one lists all statements.
            let records = read.records(CounterEpoch::UNKNOWN, samples, last)?;
            let rows = records.into_iter().map(|record| match record {
                StatementRecord::Listed(block) => PageRow::StatementCounters(Box::new(block)),
                StatementRecord::All(all) => PageRow::StatementPopulation(Box::new(all)),
            });
            return Ok(rows.collect());
        }
        rows.iter().map(|row| decode(self.recipe, row, &before.metadata, &self.budget)).collect()
    }

    pub async fn recheck(&mut self, reader: &mut impl NoticeRead) -> Result<SnapshotRecheck<Infallible>> {
        let before = self.baseline.as_ref().ok_or_else(native::invalid)?;
        let after = metadata::read(reader, &self.host, self.port).await?;
        Ok(SnapshotRecheck {
            unchanged: before.metadata.same_source(&after) && self.visible(reader).await?,
            observed_until: after.probe.now,
            settings_context: None,
            execution: None,
            scopes: vec![SnapshotScope::Available {
                source: self.recipe.source().into(),
                complete: reader.notices() == before.notices,
                error_code: None,
                unread_counts: Vec::new(),
                part: None,
            }],
        })
    }
}
