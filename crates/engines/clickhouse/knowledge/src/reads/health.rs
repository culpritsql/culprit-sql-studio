//! Operational health reads used by both scan and scheduled capture.
use culprit_model::Result;
use serde::de::DeserializeOwned;

use super::{
    DeclaredRead, Identity, NodeMinutes, Read, Session, Window, WorkerPool, decode_response, invalid_response,
    query_rows,
};
use crate::evidence::{ClickHouseNodePressure, ClickHouseObservation, ClickHouseWorkerPoolWindow};

pub struct CapturedRows {
    pub rows: Vec<ClickHouseObservation>,
    pub complete: bool,
}

pub(super) type HealthDecoder = fn(&Read, &[u8], &Identity, u32) -> Result<CapturedRows>;

impl Read {
    pub async fn capture_health(
        &self,
        session: &impl Session,
        owner: &Identity,
        window: &Window,
        limit: u32,
    ) -> Result<CapturedRows> {
        let decode = self.decode_health.ok_or_else(invalid_response)?;
        let parameters = self.health_parameters(window, limit).ok_or_else(invalid_response)?;
        let body = session.query(self.statements[0], parameters).await?;
        decode(self, &body, owner, limit)
    }
}

/// Check the whole returned roster, including the lookahead row, before publishing any observations.
pub(super) fn decode_health<R>(read: &Read, bytes: &[u8], owner: &Identity, limit: u32) -> Result<CapturedRows>
where
    R: Into<ClickHouseObservation> + DeserializeOwned,
{
    let mut rows: Vec<ClickHouseObservation> = decode_response::<R>(bytes)?.into_iter().map(Into::into).collect();
    if rows.iter().any(|point| {
        let key = point.identity();
        point.source_name() != read.source.name
            || !point.is_valid()
            || key.qualifiers.get("node") != Some(&owner.node)
            || key.qualifiers.get("database") != Some(&owner.database)
    }) {
        return Err(invalid_response());
    }
    let limit = limit.min(read.row_limit) as usize;
    let complete = rows.len() <= limit;
    rows.truncate(limit);
    Ok(CapturedRows { rows, complete })
}

impl NodeMinutes {
    pub async fn capture_node(
        session: &impl Session,
        owner: &Identity,
        window: &Window,
        limit: u32,
    ) -> Result<CapturedRows> {
        let capture = Self::READ.capture_health(session, owner, window, limit).await?;
        let mut rows = ClickHouseNodePressure::latest(&capture.rows, window.end.timestamp(), owner.uptime_s);
        rows.extend(capture.rows);
        let complete = capture.complete && rows.len() <= limit as usize;
        rows.truncate(limit as usize);
        Ok(CapturedRows { rows, complete })
    }
}

/// A worker-pool window admitted by the native lifetime and caller's remaining budget.
pub struct WorkerPoolRead<'a> {
    pub(super) node: &'a str,
    pub(super) until_minute: i64,
    pub(super) parameters: super::Parameters,
}

impl WorkerPoolRead<'_> {
    pub async fn capture(self, session: &impl Session) -> Result<CapturedRows> {
        let minutes = query_rows::<WorkerPool>(session, WorkerPool::READ.statements[0], self.parameters).await?;
        if minutes.is_empty() {
            return Ok(CapturedRows { rows: vec![], complete: false });
        }
        let point = ClickHouseWorkerPoolWindow { node: self.node.into(), until_minute: self.until_minute, minutes };
        let complete = point.complete();
        Ok(CapturedRows { rows: vec![ClickHouseObservation::WorkerPoolWindow(point)], complete })
    }
}
