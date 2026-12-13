//! One YSQL operational snapshot, including per-source completeness and final identity.
use super::native::{
    self,
    metadata::{self, Metadata},
    operational,
};
use crate::operational::{OperationalHeader, OperationalRead as Kind, OperationalRow};
use culprit_model::{ErrorCode, Result};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SnapshotRecheck, SnapshotRecord, SnapshotScope, text_query::NoticeRead,
};
use std::convert::Infallible;
pub struct OperationalCapture {
    host: String,
    port: u16,
    metadata: Option<Metadata>,
    budget: CollectionBudget,
    rows: Option<Vec<SnapshotRecord<OperationalRow>>>,
    scopes: Vec<SnapshotScope>,
}

impl OperationalCapture {
    pub fn new(host: String, port: u16, budget: CollectionBudget) -> Self {
        Self { host, port, metadata: None, budget, rows: None, scopes: vec![] }
    }

    pub async fn describe(&mut self, reader: &mut impl NoticeRead) -> Result<OperationalHeader> {
        if self.metadata.is_some() {
            return Err(native::invalid());
        }
        let meta = metadata::read(reader, &self.host, self.port).await?;
        let description = OperationalHeader {
            target: meta.database.clone(),
            node: meta.node.clone(),
            observed_from: meta.probe.now.clone(),
        };
        self.metadata = Some(meta);
        Ok(description)
    }

    pub async fn begin(&mut self, reader: &mut impl NoticeRead) -> Result<()> {
        if self.rows.is_some() || !self.scopes.is_empty() {
            return Err(native::invalid());
        }
        let meta = self.metadata.as_ref().ok_or_else(native::invalid)?;
        let mut rows = vec![];
        for &kind in Kind::ALL {
            let source = kind.source();
            let notices = reader.notices();
            match operational::read(kind, reader, meta, &self.budget).await {
                Ok((records, complete)) => {
                    let complete = complete && reader.notices() == notices;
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

    pub fn take_rows(&mut self) -> Result<Vec<SnapshotRecord<OperationalRow>>> {
        self.rows.take().ok_or_else(native::invalid)
    }

    pub async fn recheck(&mut self, reader: &mut impl NoticeRead) -> Result<SnapshotRecheck<Infallible>> {
        let before = self.metadata.as_ref().ok_or_else(native::invalid)?;
        if self.rows.is_some() || self.scopes.len() != Kind::ALL.len() {
            return Err(native::invalid());
        }
        let after = metadata::read(reader, &self.host, self.port).await?;
        Ok(SnapshotRecheck {
            settings_context: None,
            execution: None,
            unchanged: before.same_source(&after),
            observed_until: after.probe.now,
            scopes: std::mem::take(&mut self.scopes),
        })
    }
}
