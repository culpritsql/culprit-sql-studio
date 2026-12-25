//! One YSQL operational snapshot, including per-source completeness and final identity.
use super::native::{
    self,
    metadata::{self, Metadata},
    operational,
};
use super::recipes::Registration;
use crate::docdb::{self, Population, Visibility, Window};
use crate::family::rights::{ALL_STATS, OPEN};
use crate::operational::{OperationalHeader, OperationalRead as Kind, OperationalRow};
use culprit_model::{ErrorCode, Result, SourceFailure};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SnapshotRecheck, SnapshotRecord, SnapshotScope, text_query::NoticeRead,
};
use std::convert::Infallible;

/// One statement or more for each of the sources, all of them about this node alone.
pub(super) fn statements(read: &Registration, server: &crate::probe::Probe) -> Result<Vec<String>> {
    let rows = read.limit.max_snapshot_rows;
    let visibility = server.statement_role.map_or(Visibility::AllStatistics, Visibility::OwnRole);
    let window = Window::from_epoch_seconds(0.0, 1.0)?;
    let requests = server.ash_request_ids;
    Ok(vec![
        docdb::database_counters_sql(server.oid),
        crate::probe::nodes_sql(),
        docdb::clock_sql(),
        docdb::resources_sql(rows),
        docdb::activity_sql(Population::Local(None), visibility, server.oid, &window, requests, rows).0,
        docdb::activity_bounds_sql(&window).0,
        docdb::terminations_sql(Population::Local(None), visibility, &window, rows)?.0,
        docdb::termination_bounds_sql(&window, visibility).0,
    ])
}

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
            let own_only = kind.needs_all_stats() && meta.probe.statement_role.is_some();
            match operational::read(kind, reader, meta, &self.budget).await {
                Ok((records, complete)) => {
                    let complete = complete && !own_only && reader.notices() == notices;
                    rows.extend(records.into_iter().map(|record| SnapshotRecord {
                        source: source.into(),
                        record,
                        complete_scope: complete,
                    }));
                    if rows.len() > self.budget.max_snapshot_rows as usize {
                        return Err(CollectionStop::RowLimit.error());
                    }
                    self.scopes.push(SnapshotScope::Available {
                        source: source.into(),
                        complete,
                        failure: own_only.then(|| SourceFailure::missing(ALL_STATS)),
                        unread_counts: Vec::new(),
                        part: None,
                    });
                }
                Err(error)
                    if matches!(
                        error.code,
                        ErrorCode::PermissionDenied | ErrorCode::Unsupported | ErrorCode::QueryFailed
                    ) && error.detail.is_none() =>
                {
                    let rights = if kind.needs_all_stats() { ALL_STATS } else { OPEN };
                    let failure = SourceFailure::of(&error, rights);
                    self.scopes.push(SnapshotScope::Unavailable { source: source.into(), failure });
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
