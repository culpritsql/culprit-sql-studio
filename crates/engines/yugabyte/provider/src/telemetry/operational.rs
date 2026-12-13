//! Capture bounded multi-source originals on the same connection through the final metadata check.
use crate::native::{
    self,
    metadata::{self, Metadata},
    operational,
};
use culprit_model::{ErrorCode, Result};
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
use culprit_protocol::text_query::MeteredQuery as _;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::{ClientReadMetrics, NativePagedCapture, ReadBatch, SnapshotRecheck, SnapshotRecord, SnapshotScope};
use culprit_yugabyte_knowledge::operational::{OperationalHeader, OperationalRead as Kind, OperationalRow};
use std::convert::Infallible;
pub struct OperationalReader {
    io: ReadSession,
    host: String,
    port: u16,
    metadata: Option<Metadata>,
    budget: CollectionBudget,
    rows: Option<Vec<SnapshotRecord<OperationalRow>>>,
    scopes: Vec<SnapshotScope>,
}
impl OperationalReader {
    pub(crate) fn new(connector: Connector, budget: &CollectionBudget) -> Self {
        Self {
            host: connector.host.clone(),
            port: connector.port,
            io: ReadSession::new(connector, budget.clone()),
            metadata: None,
            budget: budget.clone(),
            rows: None,
            scopes: vec![],
        }
    }
}
#[async_trait::async_trait]
impl NativePagedCapture for OperationalReader {
    type Header = OperationalHeader;
    type Row = SnapshotRecord<OperationalRow>;
    type Settings = Infallible;
    type Work = ClientReadMetrics;
    async fn describe(&mut self) -> Result<OperationalHeader> {
        let meta = metadata::read(&mut self.io, &self.host, self.port).await?;
        let description = OperationalHeader {
            target: meta.database.clone(),
            node: meta.node.clone(),
            observed_from: meta.probe.now.clone(),
        };
        self.metadata = Some(meta);
        Ok(description)
    }
    async fn begin(&mut self) -> Result<()> {
        let meta = self.metadata.as_ref().ok_or_else(native::invalid)?;
        let mut rows = vec![];
        for &kind in Kind::ALL {
            let source = kind.source();
            let notices = self.io.notices();
            match operational::read(kind, &mut self.io, meta, &self.budget).await {
                Ok((records, complete)) => {
                    let complete = complete && self.io.notices() == notices;
                    rows.extend(records.into_iter().map(|record| SnapshotRecord {
                        source: source.into(),
                        record,
                        complete_scope: complete,
                    }));
                    if rows.len() > self.budget.max_snapshot_rows as usize {
                        return Err(CollectionStop::RowLimit.error());
                    }
                    self.scopes.push(SnapshotScope::Available { source: source.into(), complete, error_code: None });
                }
                Err(error)
                    if matches!(
                        error.code,
                        ErrorCode::PermissionDenied | ErrorCode::Unsupported | ErrorCode::QueryFailed
                    ) && error.detail.is_none() =>
                {
                    self.scopes.push(SnapshotScope::Unavailable { source: source.into(), error_code: error.code });
                }
                Err(error) => return Err(error),
            }
        }
        self.rows = Some(rows);
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>> {
        Ok(ReadBatch { rows: self.rows.take().ok_or_else(native::invalid)?, complete: true })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Self::Settings>> {
        let after = metadata::read(&mut self.io, &self.host, self.port).await?;
        Ok(SnapshotRecheck {
            settings_context: None,
            execution: None,
            unchanged: self.metadata.as_ref().is_some_and(|before| before.same_source(&after)),
            observed_until: after.probe.now,
            scopes: std::mem::take(&mut self.scopes),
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
