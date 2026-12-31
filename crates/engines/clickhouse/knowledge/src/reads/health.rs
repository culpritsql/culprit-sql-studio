//! Operational health reads used by both scan and scheduled capture.
use std::collections::BTreeSet;

use culprit_model::{
    Result, StateSourceCoverage,
    coverage::{FailureKindsPart, SourcePart, UnreadLog, WhyPartial},
};
use serde::de::DeserializeOwned;

use super::{
    Availability, DeclaredRead, Effort, FailureRow, Identity, NodeMinutes, Read, Session, Window, WorkerPool,
    decode_response, invalid_response, query_rows,
};
use crate::evidence::{ClickHouseNodePressure, ClickHouseObservation, ClickHouseWorkerPoolWindow};

pub struct CapturedRows {
    pub rows: Vec<ClickHouseObservation>,
    /// Why these aren't all rows that belong here.
    pub part: Option<SourcePart>,
    /// Set when the log had too much for the whole time. The rows are all that there are since then.
    pub unread_log: Option<UnreadLog>,
}

impl CapturedRows {
    pub fn new(rows: Vec<ClickHouseObservation>, part: Option<SourcePart>) -> Self {
        Self { rows, part, unread_log: None }
    }

    pub(super) fn coverage(&self, read: &Read) -> StateSourceCoverage {
        let observed = Availability::Observed { records: self.rows.len() as u32, part: self.part.clone() };
        observed.coverage(read).with_unread_log(self.unread_log.clone())
    }
}

/// A read asks for one row more than it keeps, so it knows when there are others.
pub(super) fn first_rows(found: usize, kept: usize) -> Option<SourcePart> {
    (found > kept).then_some(SourcePart::FirstRows { of: None })
}

/// A row of a health read as the server sends it.
pub(super) trait HealthRow: DeserializeOwned {
    fn part(_: &[Self], _: usize) -> Option<SourcePart>;
    fn observation(self) -> ClickHouseObservation;
}

impl<R: Into<ClickHouseObservation> + DeserializeOwned> HealthRow for R {
    fn part(_: &[Self], _: usize) -> Option<SourcePart> {
        None
    }

    fn observation(self) -> ClickHouseObservation {
        self.into()
    }
}

/// The read gives the newest failure of each kind first, and those that are enough for an incident before the others.
impl HealthRow for FailureRow {
    fn part(rows: &[Self], limit: usize) -> Option<SourcePart> {
        let &Self { kinds, enough_kinds, .. } = rows.first()?;
        let shown = rows.iter().take(limit).map(|row| (&row.failure.family, row.failure.exception_code));
        let read = shown.collect::<BTreeSet<_>>().len() as u64;
        (read < kinds).then(|| {
            let enough_left_out = enough_kinds.saturating_sub(read);
            SourcePart::FailureKinds(FailureKindsPart { read, of: kinds, enough_left_out })
        })
    }

    fn observation(self) -> ClickHouseObservation {
        ClickHouseObservation::Failure(self.failure)
    }
}

pub(super) type HealthDecoder = fn(&Read, &[u8], &Identity, u32) -> Result<CapturedRows>;

impl Read {
    pub async fn capture_health(
        &self,
        session: &impl Session,
        owner: &Identity,
        window: &Window,
        limit: u32,
        effort: &mut Effort,
    ) -> Result<CapturedRows> {
        let decode = self.decode_health.ok_or_else(invalid_response)?;
        let wanted = self.health_window(window);
        let (body, read) = effort.read(session, self, &wanted, |window| self.health_parameters(window, limit)).await?;
        Ok(CapturedRows { unread_log: read.unread_of(&wanted), ..decode(self, &body, owner, limit)? })
    }
}

/// Check the whole returned roster, including the lookahead row, before publishing any observations.
pub(super) fn decode_health<R: HealthRow>(
    read: &Read,
    bytes: &[u8],
    owner: &Identity,
    limit: u32,
) -> Result<CapturedRows> {
    let limit = limit.min(read.row_limit) as usize;
    let rows = decode_response::<R>(bytes)?;
    let part = R::part(&rows, limit);
    let mut rows: Vec<_> = rows.into_iter().map(R::observation).collect();
    if rows.iter().any(|point| {
        let key = point.identity();
        point.source_name() != read.source.name
            || !point.is_valid()
            || key.qualifiers.get("node") != Some(&owner.node)
            || key.qualifiers.get("database") != Some(&owner.database)
    }) {
        return Err(invalid_response());
    }
    let part = part.or_else(|| first_rows(rows.len(), limit));
    rows.truncate(limit);
    Ok(CapturedRows::new(rows, part))
}

impl NodeMinutes {
    pub async fn capture_node(
        session: &impl Session,
        owner: &Identity,
        window: &Window,
        limit: u32,
        effort: &mut Effort,
    ) -> Result<CapturedRows> {
        let capture = Self::READ.capture_health(session, owner, window, limit, effort).await?;
        let mut rows = ClickHouseNodePressure::latest(&capture.rows, window.end.timestamp(), owner.uptime_s);
        rows.extend(capture.rows);
        let part = capture.part.or_else(|| first_rows(rows.len(), limit as usize));
        rows.truncate(limit as usize);
        Ok(CapturedRows::new(rows, part))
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
            return Ok(CapturedRows::new(vec![], Some(SourcePart::Because(WhyPartial::LeftOut))));
        }
        let point = ClickHouseWorkerPoolWindow { node: self.node.into(), until_minute: self.until_minute, minutes };
        let part = (!point.complete()).then_some(SourcePart::Because(WhyPartial::LeftOut));
        Ok(CapturedRows::new(vec![ClickHouseObservation::WorkerPoolWindow(point)], part))
    }
}
