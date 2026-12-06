//! Native recipes over shared snapshot delivery and PostgreSQL-wire ownership. No second scheduler or destination.
mod activity;
#[cfg(test)]
mod native_tests;
mod operational;
mod recipes;
use crate::native::{
    self,
    metadata::{self, Metadata},
    schema, statements,
};
use culprit_core::read_adapter::{SnapshotReader, SnapshotRecheck, SnapshotRecord, SnapshotScope, SnapshotSource};
use culprit_core::{Error, ErrorCode, Result, telemetry::*};
use culprit_pgwire::rows::Row;
use culprit_pgwire_host::{Connector, NativeRead, ReadSession, catalog};
use culprit_read::ReadBatch;
pub(crate) use recipes::{declarations, open as source};
#[derive(Clone, Copy)]
enum Recipe {
    Statements,
    Definitions,
    Plans,
    Schema(schema::Kind),
}
impl Recipe {
    fn partition(self, meta: &Metadata) -> Result<SourcePartition> {
        if matches!(self, Self::Statements | Self::Definitions) {
            return meta
                .completed_action_context(meta)
                .map(|context| context.partition)
                .ok_or_else(|| CollectionStop::SourceUnavailable.error());
        }
        Ok(SourcePartition::Target)
    }
    fn dataset(self) -> SnapshotDataset {
        match self {
            Self::Statements => SnapshotDataset::StatementCounters,
            Self::Definitions => SnapshotDataset::StatementDefinitions,
            Self::Plans => SnapshotDataset::RetainedPlans,
            Self::Schema(kind) => kind.dataset(),
        }
    }
    fn source(self) -> &'static str {
        match self {
            Self::Statements | Self::Definitions => statements::SOURCE,
            Self::Plans => native::plans::SOURCE,
            Self::Schema(kind) => kind.source(),
        }
    }
    fn query(
        self,
        meta: &Metadata,
        layout: Option<&statements::Layout>,
        budget: &CollectionBudget,
        grammar: &culprit_core::dialect::GrammarProfile,
    ) -> Result<String> {
        let limit = budget.max_snapshot_rows as usize + 1;
        match self {
            Self::Statements | Self::Definitions => layout.ok_or_else(native::invalid)?.query(
                meta,
                matches!(self, Self::Definitions),
                limit,
                budget.max_sql_bytes as usize,
                grammar,
            ),
            Self::Schema(kind) => Ok(kind.query(meta, limit)),
            Self::Plans => native::plans::query(meta, limit, budget.max_plan_bytes as usize),
        }
    }
    fn decode(
        self,
        row: &Row,
        meta: &Metadata,
        layout: Option<&statements::Layout>,
        source: &CollectionDescription,
        budget: &CollectionBudget,
        owner: culprit_core::ResolvedEngine,
    ) -> Result<TelemetryRecord> {
        match self {
            Self::Schema(kind) => kind.decode(row, meta, budget.max_snapshot_rows as usize + 1),
            Self::Plans => {
                native::plans::decode(row, meta, source, budget.max_plan_bytes as usize, owner.plan_policy())
            }
            Self::Statements => {
                let sample = statements::counters(row, layout.ok_or_else(native::invalid)?, meta)?;
                Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
                    self.source(),
                    sample.key()?,
                    culprit_core::ObservationBody::StatementCounters(Box::new(sample)),
                )))
            }
            Self::Definitions => Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
                self.source().into(),
                ObjectDefinitionFact::Statement(Box::new(statements::definition(
                    row,
                    meta,
                    source,
                    budget.max_sql_bytes as usize,
                    owner.grammar(),
                )?)),
            )?)),
        }
    }
}
fn snapshot_source(
    connector: Connector,
    request: &CollectionRequest,
    recipe: Recipe,
) -> Result<Box<dyn TelemetrySource>> {
    Ok(Box::new(SnapshotSource::new(
        Reader {
            host: connector.host.clone(),
            port: connector.port,
            io: ReadSession::new(connector, request.budget.clone()),
            recipe,
            metadata: None,
            layout: None,
            budget: request.budget.clone(),
            notices: 0,
            rows_read: 0,
        },
        request,
    )?))
}
struct Reader {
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
impl SnapshotReader for Reader {
    type Row = Row;
    async fn describe(&mut self, _: &CollectionRequest) -> Result<CollectionDescription> {
        let meta = metadata::read(&mut self.io, &self.host, self.port).await?;
        let io = &mut self.io;
        if matches!(self.recipe, Recipe::Schema(schema::Kind::Catalog(catalog::Kind::Statistics)))
            && !culprit_yugabyte_knowledge::family::catalog::statistics_visible(move |sql, limit| async move {
                culprit_pgwire_host::QueryRead::query(io, &sql, limit).await
            })
            .await?
        {
            return Err(Error::new(ErrorCode::PermissionDenied, culprit_core::t!("collection.invalid_source")));
        }
        if matches!(self.recipe, Recipe::Statements | Recipe::Definitions) {
            let profile = self.io.owner().spec();
            self.layout = Some(statements::Layout::read(&mut self.io, &meta, profile).await?);
        }
        if self.io.notices() != 0 {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        self.notices = self.io.notices();
        let description = CollectionDescription {
            partition: self.recipe.partition(&meta)?,
            target: meta.database.clone().into(),
            source: if matches!(self.recipe, Recipe::Statements | Recipe::Definitions) {
                self.recipe.source().into()
            } else {
                format!("ysql-{}-{}", self.recipe.source(), meta.node)
            },
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(PagedSnapshotDescription {
                dataset: self.recipe.dataset(),
                observed_from: meta.probe.now.clone(),
                sources: vec![self.recipe.source().into()],
            }),
        };
        self.metadata = Some(meta);
        Ok(description)
    }
    async fn begin(&mut self, _: &CollectionRequest) -> Result<()> {
        let sql = self.recipe.query(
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
    async fn next_batch(&mut self) -> Result<ReadBatch<Row>> {
        let batch = self.io.next_batch().await?;
        if matches!(self.recipe, Recipe::Definitions | Recipe::Schema(schema::Kind::Catalog(_))) {
            self.rows_read += batch.rows.len();
            culprit_pgwire_host::read::check_declaration_limit(self.rows_read, self.budget.max_snapshot_rows as usize)?;
        }
        Ok(batch)
    }
    fn decode(&self, row: &Row, source: &CollectionDescription) -> Result<SnapshotRecord> {
        Ok(SnapshotRecord {
            source: self.recipe.source().into(),
            record: self.recipe.decode(
                row,
                self.metadata.as_ref().ok_or_else(native::invalid)?,
                self.layout.as_ref(),
                source,
                &self.budget,
                self.io.owner(),
            )?,
            complete_scope: true,
        })
    }
    async fn recheck(&mut self, _: &CollectionDescription) -> Result<SnapshotRecheck> {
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
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.io.metrics().map(Into::into)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
