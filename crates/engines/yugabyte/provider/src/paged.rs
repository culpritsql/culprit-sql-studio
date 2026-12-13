//! The YSQL session owns the original row stream, both metadata bounds and its settlement.
use crate::native::{
    self,
    metadata::{self, Metadata},
    schema, statements,
};
use culprit_model::{Error, ErrorCode, Result, t};
use culprit_pgwire::rows::Row;
use culprit_pgwire_host::{Connector, NativeRead, ReadSession, catalog};
use culprit_protocol::text_query::MeteredQuery as _;
use culprit_protocol::{CollectionBudget, CollectionStop, SourcePartition, SourceShutdown};
use culprit_read::{ClientReadMetrics, NativePagedCapture, ReadBatch, SnapshotRecheck, SnapshotScope};
use culprit_yugabyte_knowledge::paged_capture::{PageHeader, PageRead as Recipe, PageRow};
use std::convert::Infallible;
fn partition(recipe: Recipe, meta: &Metadata) -> Result<SourcePartition> {
    if matches!(recipe, Recipe::Statements | Recipe::Definitions) {
        return meta
            .completed_action_context(meta)
            .map(|context| context.partition)
            .ok_or_else(|| CollectionStop::SourceUnavailable.error());
    }
    Ok(SourcePartition::Target)
}
fn query(
    recipe: Recipe,
    meta: &Metadata,
    layout: Option<&statements::Layout>,
    budget: &CollectionBudget,
    grammar: &culprit_model::GrammarProfile,
) -> Result<String> {
    let limit = budget.max_snapshot_rows as usize + 1;
    match recipe {
        Recipe::Statements | Recipe::Definitions => layout.ok_or_else(native::invalid)?.query(
            meta,
            matches!(recipe, Recipe::Definitions),
            limit,
            budget.max_sql_bytes as usize,
            grammar,
        ),
        Recipe::Schema(kind) => Ok(schema::query(kind, meta, limit)),
        Recipe::Plans => native::plans::query(meta, limit, budget.max_plan_bytes as usize),
    }
}

fn decode(
    recipe: Recipe,
    row: &Row,
    meta: &Metadata,
    layout: Option<&statements::Layout>,
    budget: &CollectionBudget,
) -> Result<PageRow> {
    match recipe {
        Recipe::Schema(kind) => schema::decode(kind, row, meta, budget.max_snapshot_rows as usize + 1),
        Recipe::Plans => native::plans::decode(row, meta, budget.max_plan_bytes as usize).map(PageRow::RetainedPlan),
        Recipe::Statements => {
            statements::counters(row, layout.ok_or_else(native::invalid)?, meta).map(PageRow::StatementCounters)
        }
        Recipe::Definitions => {
            statements::definition(row, meta).map(|(id, statement)| PageRow::StatementDefinition(id, statement))
        }
    }
}
pub struct PageReader {
    io: ReadSession,
    host: String,
    port: u16,
    recipe: Recipe,
    metadata: Option<Metadata>,
    layout: Option<statements::Layout>,
    budget: CollectionBudget,
    notices: u64,
    rows_read: usize,
}
#[async_trait::async_trait]
impl NativePagedCapture for PageReader {
    type Header = PageHeader;
    type Settings = Infallible;
    type Work = ClientReadMetrics;
    type Row = PageRow;
    async fn describe(&mut self) -> Result<PageHeader> {
        let meta = metadata::read(&mut self.io, &self.host, self.port).await?;
        let io = &mut self.io;
        if matches!(self.recipe, Recipe::Schema(schema::Kind::Catalog(catalog::Kind::Statistics)))
            && !culprit_yugabyte_knowledge::family::catalog::statistics_visible(move |sql, limit| async move {
                culprit_pgwire_host::QueryRead::query(io, &sql, limit).await
            })
            .await?
        {
            return Err(Error::new(ErrorCode::PermissionDenied, t!("collection.invalid_source")));
        }
        if matches!(self.recipe, Recipe::Statements | Recipe::Definitions) {
            let profile = self.io.owner().spec();
            self.layout = Some(statements::Layout::read(&mut self.io, &meta, profile).await?);
        }
        if self.io.notices() != 0 {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        self.notices = self.io.notices();
        let description = PageHeader {
            read: self.recipe,
            target: meta.database.clone(),
            partition: partition(self.recipe, &meta)?,
            node: meta.node.clone(),
            database_oid: meta.probe.oid,
            version: meta.probe.version.clone(),
            observed_from: meta.probe.now.clone(),
            owner: self.io.owner(),
            max_sql_bytes: self.budget.max_sql_bytes as usize,
        };
        self.metadata = Some(meta);
        Ok(description)
    }
    async fn begin(&mut self) -> Result<()> {
        let sql = query(
            self.recipe,
            self.metadata.as_ref().ok_or_else(native::invalid)?,
            self.layout.as_ref(),
            &self.budget,
            self.io.owner().grammar(),
        )?;
        let limit = self.budget.max_snapshot_rows as usize + 1;
        if matches!(self.recipe, Recipe::Schema(schema::Kind::Settings)) {
            let names = culprit_yugabyte_knowledge::settings::READ.names();
            let values = culprit_pgwire_host::ArrayParameter::Text(names.map(str::to_owned).collect());
            self.io.begin_array_stream(&sql, values, limit).await
        } else {
            self.io.begin_stream(&sql, limit).await
        }
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<PageRow>> {
        let batch = self.io.next_batch().await?;
        if matches!(self.recipe, Recipe::Definitions | Recipe::Schema(schema::Kind::Catalog(_))) {
            self.rows_read += batch.rows.len();
            culprit_pgwire_host::read::check_declaration_limit(self.rows_read, self.budget.max_snapshot_rows as usize)?;
        }
        let metadata = self.metadata.as_ref().ok_or_else(native::invalid)?;
        let rows = batch
            .rows
            .iter()
            .map(|row| decode(self.recipe, row, metadata, self.layout.as_ref(), &self.budget))
            .collect::<Result<_>>()?;
        Ok(ReadBatch { rows, complete: batch.complete })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        let after = metadata::read(&mut self.io, &self.host, self.port).await?;
        let before = self.metadata.as_ref().ok_or_else(native::invalid)?;
        let io = &mut self.io;
        Ok(SnapshotRecheck {
            settings_context: None,
            execution: None,
            unchanged: before.same_source(&after)
                && (!matches!(self.recipe, Recipe::Schema(schema::Kind::Catalog(catalog::Kind::Statistics)))
                    || culprit_yugabyte_knowledge::family::catalog::statistics_visible(move |sql, limit| async move {
                        culprit_pgwire_host::QueryRead::query(io, &sql, limit).await
                    })
                    .await?),
            observed_until: after.probe.now,
            scopes: vec![SnapshotScope::Available {
                source: self.recipe.source().into(),
                complete: self.io.notices() == self.notices,
                error_code: None,
            }],
        })
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

impl PageReader {
    pub(crate) fn new(connector: Connector, recipe: Recipe, budget: &CollectionBudget) -> Self {
        Self {
            host: connector.host.clone(),
            port: connector.port,
            io: ReadSession::new(connector, budget.clone()),
            recipe,
            metadata: None,
            layout: None,
            budget: budget.clone(),
            notices: 0,
            rows_read: 0,
        }
    }
}
