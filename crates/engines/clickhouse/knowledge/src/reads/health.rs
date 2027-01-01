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
    /// The server counted them itself, so the coverage can say how many aren't here.
    pub(super) kinds: Option<FailureKinds>,
    /// Set when the log had too much for the whole time. The rows are all that there are since then.
    pub unread_log: Option<UnreadLog>,
}

impl CapturedRows {
    pub fn new(rows: Vec<ClickHouseObservation>, part: Option<SourcePart>) -> Self {
        Self { rows, part, kinds: None, unread_log: None }
    }

    /// Keep the first rows, at most so many. The coverage says that there were more.
    pub(super) fn keep(&mut self, most: usize) {
        if self.rows.len() > most {
            self.part.get_or_insert(SourcePart::FirstRows { of: None });
            self.rows.truncate(most);
        }
        if let Some(left_out) = self.kinds.and_then(|kinds| kinds.left_out_of(&self.rows)) {
            self.part = Some(left_out);
        }
    }

    pub(super) fn coverage(&self, read: &Read) -> StateSourceCoverage {
        let observed = Availability::Observed { records: self.rows.len() as u32, part: self.part.clone() };
        observed.coverage(read).with_unread_log(self.unread_log.clone())
    }
}

/// So many kinds of failure are in the log, and so many of them are frequent enough for an incident.
#[derive(Clone, Copy)]
pub(super) struct FailureKinds {
    all: u64,
    enough: u64,
}

impl FailureKinds {
    fn left_out_of(self, rows: &[ClickHouseObservation]) -> Option<SourcePart> {
        let shown = rows.iter().filter_map(|row| match row {
            ClickHouseObservation::Failure(failure) => Some((&failure.family, failure.exception_code)),
            _ => None,
        });
        let read = shown.collect::<BTreeSet<_>>().len() as u64;
        (read < self.all).then(|| {
            let enough_left_out = self.enough.saturating_sub(read);
            SourcePart::FailureKinds(FailureKindsPart { read, of: self.all, enough_left_out })
        })
    }
}

/// So many rows of each list stay if all lists together may have `most`. Only the longest ones lose some.
pub(super) fn rows_that_stay(lengths: &[usize], most: usize) -> Vec<usize> {
    let mut shortest_first: Vec<_> = (0..lengths.len()).collect();
    shortest_first.sort_by_key(|&list| lengths[list]);
    let (mut stay, mut left) = (vec![0; lengths.len()], most);
    for (done, list) in shortest_first.into_iter().enumerate() {
        stay[list] = lengths[list].min(left / (lengths.len() - done));
        left -= stay[list];
    }
    stay
}

/// A row of a health read as the server sends it.
pub(super) trait HealthRow: DeserializeOwned {
    fn kinds(_: &[Self]) -> Option<FailureKinds>;
    fn observation(self) -> ClickHouseObservation;
}

impl<R: Into<ClickHouseObservation> + DeserializeOwned> HealthRow for R {
    fn kinds(_: &[Self]) -> Option<FailureKinds> {
        None
    }

    fn observation(self) -> ClickHouseObservation {
        self.into()
    }
}

/// The read gives the newest failure of each kind first, and those that are enough for an incident before the others.
impl HealthRow for FailureRow {
    fn kinds(rows: &[Self]) -> Option<FailureKinds> {
        rows.first().map(|row| FailureKinds { all: row.kinds, enough: row.enough_kinds })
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
    let kinds = R::kinds(&rows);
    let rows: Vec<_> = rows.into_iter().map(R::observation).collect();
    if rows.iter().any(|point| {
        let key = point.identity();
        point.source_name() != read.source.name
            || !point.is_valid()
            || key.qualifiers.get("node") != Some(&owner.node)
            || key.qualifiers.get("database") != Some(&owner.database)
    }) {
        return Err(invalid_response());
    }
    // The read asked for one row more than it keeps, so it knows when there are others.
    let mut captured = CapturedRows { kinds, ..CapturedRows::new(rows, None) };
    captured.keep(limit);
    Ok(captured)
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
        let mut captured = CapturedRows::new(rows, capture.part);
        captured.keep(limit as usize);
        Ok(captured)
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
