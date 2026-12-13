//! One closed native log-capture owner. CDC and change feed retain distinct data and coverage.

use super::native_clock;
use crate::{
    cdc, change_feed,
    conn::Pool,
    local_source::Context,
    read::{NativeRead, ReadError, ReadSession, invalid_data},
};
use culprit_model::{ErrorCode, Result, StateSourceCoverage, time::ObservationBounds};
use culprit_mssql_knowledge::operations::change_capture::ChangeCaptureSource;
use culprit_mssql_knowledge::operations::{
    cdc::{MAX_MSSQL_CDC_ERROR_ROWS, MAX_MSSQL_CDC_SCAN_ROWS, MssqlCdcData, MssqlCdcStatus},
    change_capture::{ChangeCaptureFrame, ChangeCaptureRecord, MssqlChangeCaptureFamily},
    change_feed::{MssqlChangeFeedAvailability, MssqlChangeFeedData},
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;

use std::sync::Arc;

#[derive(Clone, Copy)]
enum Population {
    Scans,
    Errors,
}
impl Population {
    fn index(self) -> usize {
        match self {
            Self::Scans => 1,
            Self::Errors => 2,
        }
    }
    fn source(self, family: MssqlChangeCaptureFamily) -> &'static str {
        family.sources()[self.index()]
    }
    fn maximum(self, family: MssqlChangeCaptureFamily) -> usize {
        family.maximum(self.index())
    }
    async fn read(
        self,
        family: MssqlChangeCaptureFamily,
        reader: &mut impl NativeRead,
        database_id: u32,
        limit: usize,
    ) -> Result<Vec<Point>> {
        match (family, self) {
            (MssqlChangeCaptureFamily::Cdc, Self::Scans) => {
                Ok(cdc::scans(reader, database_id, limit).await?.into_iter().map(Point::Cdc).collect())
            }
            (MssqlChangeCaptureFamily::Cdc, Self::Errors) => {
                Ok(cdc::errors(reader, database_id, limit).await?.into_iter().map(Point::Cdc).collect())
            }
            (MssqlChangeCaptureFamily::ChangeFeed, Self::Scans) => {
                Ok(change_feed::scans(reader, database_id, limit).await?.into_iter().map(Point::ChangeFeed).collect())
            }
            (MssqlChangeCaptureFamily::ChangeFeed, Self::Errors) => {
                Ok(change_feed::errors(reader, database_id, limit).await?.into_iter().map(Point::ChangeFeed).collect())
            }
        }
    }
}
enum Point {
    Cdc(cdc::Point),
    ChangeFeed(change_feed::Point),
}
impl Point {
    fn bind(self, context: &NativeReadContext, position: u32) -> ChangeCaptureRecord {
        match self {
            Self::Cdc(point) => ChangeCaptureRecord::Cdc(point.bind(context, position)),
            Self::ChangeFeed(point) => ChangeCaptureRecord::ChangeFeed(point.bind(context, position)),
        }
    }
}
enum Availability {
    Cdc(MssqlCdcStatus),
    ChangeFeed(MssqlChangeFeedAvailability),
}
impl Availability {
    fn from_point(point: &Point) -> Result<Self> {
        match point {
            Point::Cdc(cdc::Point { data: MssqlCdcData::Status(value), .. }) => Ok(Self::Cdc(value.clone())),
            Point::ChangeFeed(change_feed::Point { data: MssqlChangeFeedData::Availability(value), .. }) => {
                Ok(Self::ChangeFeed(value.clone()))
            }
            _ => Err(invalid_data()),
        }
    }
    fn unavailable(&self, population: Population, writable: Option<bool>) -> Option<StateSourceCoverage> {
        match self {
            Self::Cdc(status) => cdc_unavailable(population, status, writable),
            Self::ChangeFeed(status) => change_feed_unavailable(population, status, writable),
        }
    }
}
async fn availability(
    family: MssqlChangeCaptureFamily,
    reader: &mut impl NativeRead,
    context: &Context,
) -> Result<Point> {
    match family {
        MssqlChangeCaptureFamily::Cdc => cdc::status(reader, context).await.map(Point::Cdc),
        MssqlChangeCaptureFamily::ChangeFeed => change_feed::availability(reader, context).await.map(Point::ChangeFeed),
    }
}
const MAX_ROWS: u32 = 1 + MAX_MSSQL_CDC_SCAN_ROWS as u32 + MAX_MSSQL_CDC_ERROR_ROWS as u32;
// Original/final boxed authority 3+3, status 1, two pressure admissions, two DMV reads and end clock 1.
const MAX_READER_QUERIES: u32 = 12;
const MAX_QUERIES: u32 = MAX_READER_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_ROWS),
        page_rows: requested.page_rows.min(32),
        page_bytes: requested.page_bytes.min(64 * 1024),
        total_bytes: requested.total_bytes.min(256 * 1024),
        max_pages: requested.max_pages.min(MAX_ROWS),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}
pub type ChangeCapture = Box<dyn NativeFrozenCapture<Frame = ChangeCaptureFrame, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    family: MssqlChangeCaptureFamily,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<ChangeCapture> {
    let budget = bounded_budget(budget);
    let limit = budget.max_snapshot_rows as usize;
    let io = ReadSession::collection(pool, budget)?;
    Ok(Box::new(ChangeCaptureReader { io, host, port, limit, context: None, family }))
}
struct ChangeCaptureReader<R: NativeRead> {
    io: R,
    limit: usize,
    host: String,
    port: u16,
    context: Option<(Context, String)>,
    family: MssqlChangeCaptureFamily,
}
impl<R: NativeRead> ChangeCaptureReader<R> {
    async fn admit(&mut self, context: &Context) -> Result<()> {
        if context.activity.edition == crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE {
            crate::resources::admit_resources(&mut self.io).await
        } else {
            crate::resources::admit_instance_resources(&mut self.io).await
        }
        .map_err(ReadError::into_error)
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for ChangeCaptureReader<R> {
    type Frame = ChangeCaptureFrame;
    type Work = crate::SourceReadMetrics;
    async fn observe(&mut self) -> Result<ChangeCaptureFrame> {
        let context = Context::read(&mut self.io, &self.host, self.port).await?;
        require_owner(&context)?;
        let mut points = Vec::new();
        let mut sources = Vec::new();
        let status = match availability(self.family, &mut self.io, &context).await {
            Ok(point) => {
                let status = Availability::from_point(&point)?;
                points.push((point, 1));
                sources.push(StateSourceCoverage::collected(self.family.sources()[0].into(), 1));
                Some(status)
            }
            Err(error) => {
                sources.push(crate::read::source_failure(self.family.sources()[0].into(), error)?);
                None
            }
        };
        for population in [Population::Scans, Population::Errors] {
            let name = population.source(self.family);
            let maximum = population.maximum(self.family);
            if let Some(unavailable) =
                unavailable(self.family, population, status.as_ref(), sources.first(), context.activity.writable)
            {
                sources.push(unavailable);
                continue;
            }
            let remaining = self.limit.saturating_sub(points.len());
            if remaining == 0 {
                sources.push(StateSourceCoverage::unavailable(
                    name.into(),
                    CollectionStop::RowLimit.error().code,
                    Some(CollectionStop::RowLimit),
                ));
                continue;
            }
            self.admit(&context).await?;
            let limit = remaining.min(maximum);
            let result = population.read(self.family, &mut self.io, context.database_id, limit).await;
            match result {
                Ok(mut rows) => {
                    let complete = rows.len() <= limit;
                    rows.truncate(limit);
                    let mut coverage = StateSourceCoverage::observed(name.into(), rows.len() as u32, complete);
                    if !complete {
                        coverage.stopped = Some(CollectionStop::RowLimit);
                    }
                    sources.push(coverage);
                    points.extend(rows.into_iter().enumerate().map(|(index, row)| (row, index as u32 + 1)));
                }
                Err(error) => sources.push(crate::read::source_failure(name.into(), error)?),
            }
        }
        let (until, _) = native_clock::clock(&mut self.io).await?;
        if ObservationBounds::new(&context.activity.at, &until).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let read = NativeReadContext {
            target: context.activity.database.clone().into(),
            partition: context.source_partition()?,
            observed_from: context.activity.at.clone(),
            observed_until: until.clone(),
            database_writable: context.activity.writable,
        };
        let records = points.into_iter().map(|(point, position)| point.bind(&read, position)).collect();
        self.context = Some((context, until));
        Ok(ChangeCaptureFrame { family: self.family, context: read, records, sources })
    }
    async fn verify(&mut self) -> Result<bool> {
        let (original, until) = self.context.as_ref().ok_or_else(invalid_data)?;
        let after = original.recheck(&mut self.io, &self.host, self.port).await?;
        require_owner(&after)?;
        Ok(original.same_source(&after)
            && original.database_wide == after.database_wide
            && original.completed(&after).is_ok()
            && ObservationBounds::new(until, &after.activity.at).is_some())
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
fn require_owner(context: &Context) -> Result<()> {
    if !context.is_qualified()
        || !context.source_partition()?.is_qualified()
        || context.connection_generation().is_none_or(|generation| generation == 0)
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    Ok(())
}
fn unavailable(
    family: MssqlChangeCaptureFamily,
    population: Population,
    status: Option<&Availability>,
    status_source: Option<&StateSourceCoverage>,
    writable: Option<bool>,
) -> Option<StateSourceCoverage> {
    let Some(status) = status else {
        return Some(StateSourceCoverage::unavailable(
            population.source(family).into(),
            status_source.and_then(|source| source.error_code).unwrap_or(ErrorCode::QueryFailed),
            status_source.and_then(|source| source.stopped),
        ));
    };
    status.unavailable(population, writable)
}
fn cdc_unavailable(
    population: Population,
    status: &MssqlCdcStatus,
    writable: Option<bool>,
) -> Option<StateSourceCoverage> {
    let name = population.source(MssqlChangeCaptureFamily::Cdc);
    if status.enabled == Some(false) {
        return Some(StateSourceCoverage::not_applicable(name.into()));
    }
    if status.enabled.is_none() || writable.is_none() || status.has_permission.is_none() {
        let stop = CollectionStop::SourceUnavailable;
        return Some(StateSourceCoverage::unavailable(name.into(), stop.error().code, Some(stop)));
    }
    let layout = match population {
        Population::Scans => status.scan_layout_available,
        Population::Errors => status.error_layout_available,
    };
    let code = if writable != Some(true) {
        Some(ErrorCode::Unsupported)
    } else if status.has_permission != Some(true) {
        Some(ErrorCode::PermissionDenied)
    } else if !layout {
        Some(ErrorCode::Unsupported)
    } else {
        None
    };
    code.map(|code| StateSourceCoverage::unavailable(name.into(), code, None))
}
fn change_feed_unavailable(
    population: Population,
    status: &MssqlChangeFeedAvailability,
    writable: Option<bool>,
) -> Option<StateSourceCoverage> {
    let name = population.source(MssqlChangeCaptureFamily::ChangeFeed);
    if writable.is_none() || status.has_permission().is_none() {
        let stop = CollectionStop::SourceUnavailable;
        return Some(StateSourceCoverage::unavailable(name.into(), stop.error().code, Some(stop)));
    }
    let layout = match population {
        Population::Scans => status.scan_layout_available,
        Population::Errors => status.error_layout_available,
    };
    let supported = status.native_major >= 16 || matches!(status.native_edition, 5 | 8);
    let code = if !supported || writable != Some(true) {
        Some(ErrorCode::Unsupported)
    } else if status.has_permission() != Some(true) {
        Some(ErrorCode::PermissionDenied)
    } else if !layout {
        Some(ErrorCode::Unsupported)
    } else {
        None
    };
    code.map(|code| StateSourceCoverage::unavailable(name.into(), code, None))
}
#[cfg(test)]
mod tests;
