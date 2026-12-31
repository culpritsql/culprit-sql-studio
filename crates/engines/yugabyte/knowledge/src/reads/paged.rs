//! YSQL page selection, bounded decoding, and final identity evidence on one admitted source.
use super::approval::Approval;
use super::native::{
    self,
    metadata::{self, Metadata},
    schema, statements as counters,
};
use super::recipes::{Registration, Route, TELEMETRY};
use super::{history, members};
use crate::{
    catalog_scan::OriginalRelation,
    family::{
        catalog::{Withheld, withheld_sql},
        statement_history::{StatementMemory, StatementRead},
        statement_texts,
    },
    paged_capture::{PageHeader, PageRead as Recipe, PageRow},
    probe::Probe,
    statements::{RELATION_COLUMNS_SQL, TRUSTED_EXTENSION_FUNCTION_SQL},
};
use culprit_check_kit::statement_changes::{CounterEpoch, MAX_LISTED, StatementRecord, listed_within};
use culprit_model::{
    Engine, MeasurementScope, Result,
    coverage::{HiddenRows, OtherMembers, SourcePart, UnreadAnswer, WhyPartial},
    error::{DeclaredRight, Held},
};
use culprit_protocol::{
    CatalogDefinitionKind, CollectionBudget, CollectionStop, NativeReadContext, SnapshotRecheck, SnapshotScope,
    query_definitions::seen::SeenStatements,
    text_query::{ArrayParameter, NoticeRead, Row, left_out_rows},
};
use std::{collections::BTreeSet, convert::Infallible, sync::Arc};

/// What the last complete read of the statement counters leaves for the next one.
pub struct EarlierStatements {
    metadata: Metadata,
    columns: BTreeSet<String>,
    statements: Arc<StatementMemory>,
}

/// Every node keeps its own statements, and only the most expensive ones of a full node fit into a capture. The session's
/// own setup, two three-query identity bounds, the extension's form and columns, a survey and one read of the counters.
///
/// On a node of 2026.1 with 4,800 statements, a read costs 0.5 s of CPU, and most of that is the new session. The longest of
/// its statements took 0.22 s.
pub(super) const STATEMENTS_LIMIT: CollectionBudget =
    CollectionBudget { max_snapshot_rows: MAX_LISTED, max_queries: 11, ..TELEMETRY };

/// The session's own setup, two three-query identity bounds, and one list. A database with more tables or indexes than this
/// keeps those with the lowest OIDs, and the capture says how many there are.
///
/// On a node of 2026.1, the session and its two questions who the server is cost 0.3 s of CPU, and 2,000 tables with 6,000
/// indexes 0.1 s more for the tables and 0.3 s for the indexes. Such a list took up to 0.5 s of the second that it may
/// take. With many more, it runs out of its time and the read fails, because a set that is joined has no first rows.
pub(super) const CATALOG_LIMIT: CollectionBudget =
    CollectionBudget { max_snapshot_rows: 10_000, max_queries: 8, ..TELEMETRY };

/// The list of the indexes also says how often its node read each of them, which costs nothing that could be measured on a
/// node of 2026.1 with 1,200 indexes. One more question says which other nodes count for themselves.
pub(super) const INDEXES_LIMIT: CollectionBudget = CollectionBudget { max_queries: 9, ..CATALOG_LIMIT };

/// Which node the read asked, and since when that one runs. Each node has its own statements and plans, so without its name
/// they are nobody's. It has the same tables as every other node.
fn execution(recipe: Recipe, before: &Metadata, after: &Metadata) -> Result<Option<NativeReadContext>> {
    let node = before.completed_action_context(after);
    match recipe {
        Recipe::Statements | Recipe::Definitions | Recipe::Plans => {
            node.map(Some).ok_or_else(|| CollectionStop::SourceUnavailable.error())
        }
        Recipe::Schema(schema::Kind::Tables | schema::Kind::Indexes) => Ok(node),
        Recipe::Schema(schema::Kind::Catalog(_) | schema::Kind::Settings) => Ok(None),
    }
}

/// How many rows of the node a read takes. Only statements share a record with others.
fn row_limit(recipe: Recipe, budget: &CollectionBudget) -> usize {
    let rows = if recipe == Recipe::Statements { listed_within(budget) } else { budget.max_snapshot_rows };
    rows as usize
}

fn counts_statements(recipe: Recipe) -> bool {
    matches!(recipe, Recipe::Statements | Recipe::Definitions)
}

/// Each node counts for itself how often it reads an index.
fn counts_index_reads(recipe: Recipe) -> bool {
    matches!(recipe, Recipe::Schema(schema::Kind::Indexes))
}

/// Whatever a node counts or is set to. The definitions are those of the whole database, whichever node lists them.
fn is_about_one_node(recipe: Recipe) -> bool {
    !matches!(recipe, Recipe::Schema(schema::Kind::Tables | schema::Kind::Catalog(_)))
}

/// The rights without which the node leaves something out of a list and says nothing.
fn needs_of(recipe: Recipe) -> &'static [DeclaredRight] {
    match recipe {
        Recipe::Schema(schema::Kind::Catalog(CatalogDefinitionKind::Statistics)) => crate::family::rights::TABLES,
        _ => &[],
    }
}

/// The statement of the pages, and the questions that the read asks before it can write that statement.
pub(super) fn statements(read: &Registration, server: &Probe) -> Result<Vec<String>> {
    let Route::Snapshot(recipe) = read.route else { return Err(native::invalid()) };
    let mut statements = vec![];
    if !needs_of(recipe).is_empty() {
        statements.push(withheld_sql());
    }
    if counts_index_reads(recipe) {
        statements.push(members::sql());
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
    if recipe == Recipe::Plans {
        statements.push(history::TRACKED_SQL.into());
    }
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
        Recipe::Schema(kind) => schema::decode(kind, row, meta),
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
    /// How many rows the node has. Only a list of tables or indexes says so.
    all_rows: Option<u64>,
    /// Only a read of the statement counters looks at it.
    earlier: Option<Arc<EarlierStatements>>,
    /// Only for the statement counters.
    statements: Option<StatementRead>,
    unread_texts: Option<UnreadAnswer>,
    /// Only for the list of the indexes.
    others: Option<OtherMembers>,
    /// The read got to its end without leaving out a row, and it was one node with one start all the time.
    complete: bool,
}
impl PageCapture {
    pub fn new(host: String, port: u16, owner: Engine, recipe: Recipe, budget: CollectionBudget) -> Self {
        Self {
            host,
            port,
            owner,
            recipe,
            budget,
            baseline: None,
            rows_read: 0,
            all_rows: None,
            earlier: None,
            statements: None,
            unread_texts: None,
            others: None,
            complete: false,
        }
    }

    /// Compares the read with an earlier one, if the same node still counts the same way.
    pub fn after(self, earlier: Option<Arc<EarlierStatements>>) -> Self {
        Self { earlier, ..self }
    }

    /// What the node may have left out of this list for want of a right.
    async fn hidden(&self, reader: &mut impl NoticeRead) -> Option<HiddenRows> {
        let needs = needs_of(self.recipe);
        needs.iter().find_map(|need| need.every_row)?;
        let told = Withheld::read(move |sql, limit| async move { reader.query(&sql, limit).await }).await;
        HiddenRows::of(needs, &[], |right| told.as_ref().map_or(Held::NotKnown, |told| told.held(right)))
    }

    pub async fn describe(&mut self, reader: &mut impl NoticeRead, approval: Approval<'_>) -> Result<PageHeader> {
        if self.baseline.is_some() || self.owner.id() != culprit_yugabyte_portable::ID {
            return Err(native::invalid());
        }
        approval.ensure_active()?;
        let meta = metadata::read(reader, &self.host, self.port).await?;
        approval.admit(reader, &meta)?;
        if is_about_one_node(self.recipe) {
            meta.named()?;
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
            execution: execution(self.recipe, &meta, &meta)?,
            node: meta.node.clone(),
            database_oid: meta.probe.oid,
            version: meta.probe.version.clone(),
            observed_from: meta.probe.now.clone(),
            owner: self.owner,
            max_sql_bytes: self.budget.max_sql_bytes as usize,
        };

        if counts_index_reads(self.recipe) {
            self.others = Some(members::read(reader, &meta.node, |node| self.recipe.source_on(node)).await?);
        }

        let (listed, surveyed) = selection.map(|chosen| (chosen.condition, chosen.all)).unzip();
        self.statements = layout.as_ref().filter(|_| self.recipe == Recipe::Statements).map(|layout| {
            let earlier = self.earlier.as_ref().filter(|earlier| {
                earlier.metadata.same_statement_counters(&meta) && earlier.columns == layout.0.columns
            });
            let earlier = earlier.map(|earlier| Arc::clone(&earlier.statements));
            StatementRead::new(layout.0.selected_work(), MeasurementScope::Node, earlier, surveyed)
        });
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
        self.rows_read += rows.len();
        if matches!(self.recipe, Recipe::Schema(schema::Kind::Tables | schema::Kind::Indexes))
            && self.all_rows.is_none()
        {
            self.all_rows = rows.first().map(OriginalRelation::all_rows).transpose()?;
        }
        if let Some(read) = &mut self.statements {
            let layout = before.layout.as_ref().ok_or_else(native::invalid)?;
            let samples =
                rows.iter().map(|row| counters::counters(row, layout, &before.metadata)).collect::<Result<_>>()?;
            // An older node says nothing about them, so its reads are never compared.
            let epoch = rows.first().map(crate::family::statements::counter_epoch).transpose()?;
            let records = read.records(epoch.unwrap_or(CounterEpoch::UNKNOWN), samples, last)?;
            let rows = records.into_iter().map(|record| match record {
                StatementRecord::Listed(block) => PageRow::StatementCounters(Box::new(block)),
                StatementRecord::All(all) => PageRow::StatementPopulation(all),
            });
            return Ok(rows.collect());
        }
        rows.iter().map(|row| decode(self.recipe, row, &before.metadata, &self.budget)).collect()
    }

    /// The SQL that sessions have shown of the statements that lead this read. The caller asks after the last rows.
    pub async fn known_statements(&mut self, seen: &dyn SeenStatements) -> Option<PageRow> {
        let database = self.baseline.as_ref()?.metadata.database.clone().into();
        let read = self.statements.as_ref()?;
        let known = statement_texts::known_of(read, seen, &database, &mut self.unread_texts).await?;
        Some(PageRow::ShownStatements(known))
    }

    pub async fn recheck(
        &mut self,
        reader: &mut impl NoticeRead,
        approval: Approval<'_>,
    ) -> Result<SnapshotRecheck<Infallible>> {
        let before = self.baseline.as_ref().ok_or_else(native::invalid)?;
        let after = metadata::read(reader, &self.host, self.port).await?;
        approval.complete_read(reader, &before.metadata, &after)?;
        let cut = left_out_rows(self.rows_read, row_limit(self.recipe, &self.budget));
        let unchanged = before.metadata.same_source(&after);
        let hidden = self.hidden(reader).await;
        if self.recipe == Recipe::Plans && self.rows_read == 0 && history::keeps_no_plans(reader).await? {
            return Err(history::not_kept().into_error());
        }
        let complete = reader.notices() == before.notices;
        self.complete = unchanged && complete && !cut;
        // If something else answers at the end, the host drops the read with all its rows.
        let execution = if unchanged { execution(self.recipe, &before.metadata, &after)? } else { None };
        Ok(SnapshotRecheck {
            unchanged,
            observed_until: after.probe.identity.now,
            settings_context: None,
            execution: execution.map(Box::new),
            scopes: vec![
                SnapshotScope::Available {
                    source: self.recipe.source().into(),
                    failure: None,
                    unread_counts: Vec::new(),
                    part: cut
                        .then_some(SourcePart::FirstRows { of: self.all_rows })
                        .or((!complete).then_some(SourcePart::Because(WhyPartial::LeftOut))),
                    unread_texts: self.unread_texts.clone(),
                    unread_use: None,
                    other_members: self.others.clone(),
                    unproven_right: None,
                    unplaced: None,
                    hidden_start: None,
                    server_started_at: None,
                }
                .without_hidden(hidden),
            ],
        })
    }

    /// What the next read of the statement counters compares itself with. None if this one isn't complete.
    pub fn remembered(&mut self) -> Option<Arc<EarlierStatements>> {
        if !self.complete {
            return None;
        }
        let statements = Arc::new(self.statements.take()?.remembered()?);
        let Baseline { metadata, layout, .. } = self.baseline.take()?;
        Some(Arc::new(EarlierStatements { metadata, columns: layout?.0.columns, statements }))
    }
}
