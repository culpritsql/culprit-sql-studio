//! One native change-capture authority for CDC and change feeds. Each source retains its own coverage.
mod fields;
use super::{cdc, change_feed};
use crate::local_source::Context;
use crate::operations::cdc::{MAX_MSSQL_CDC_ERROR_ROWS, MAX_MSSQL_CDC_SCAN_ROWS, MssqlCdcData, MssqlCdcStatus};
use crate::operations::change_capture::{
    ChangeCaptureFrame, ChangeCaptureRecord, ChangeCaptureSource, MssqlChangeCaptureFamily,
};
use crate::operations::change_feed::{MssqlChangeFeedAvailability, MssqlChangeFeedData};
use crate::rights;
use crate::row::{NativeRow, RowError, decode_rows, invalid_data};
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::session::{ReadError, SqlServerSession, clock as native_clock};
use crate::sql_parameter::SqlParameter;
use culprit_model::coverage::UnreadCount;
use culprit_model::time::ObservationBounds;
use culprit_model::{ErrorCode, Result, SourceFailure, StateSourceCoverage};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext};
pub use fields::TimedChange;
pub(super) use fields::{layout, local_time, native_id, native_lsn};
/// The newest rows of one of these views, at most as many as the read may keep.
pub struct Changes<T> {
    pub points: Vec<T>,
    /// The server has more of them.
    pub limited: bool,
    pub unread_counts: Vec<UnreadCount>,
}
impl<T> Changes<T> {
    fn map<U>(self, bind: impl FnMut(T) -> U) -> Changes<U> {
        let Self { points, limited, unread_counts } = self;
        Changes { points: points.into_iter().map(bind).collect(), limited, unread_counts }
    }
}
pub(super) async fn changes<T>(
    reader: &mut impl SqlServerSession,
    sql: &str,
    limit: usize,
    decode: impl FnMut(&NativeRow) -> Result<T, RowError>,
) -> Result<Changes<T>> {
    let rows = reader
        .query(sql, vec![SqlParameter::Integer(limit as i64 + 1)], limit + 1)
        .await
        .map_err(ReadError::into_error)?;
    let mut unread_counts = Vec::new();
    let points = decode_rows(rows.iter().take(limit), &mut unread_counts, decode)?;
    Ok(Changes { points, limited: rows.len() > limit, unread_counts })
}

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
        reader: &mut impl SqlServerSession,
        database_id: u32,
        limit: usize,
    ) -> Result<Changes<Point>> {
        match (family, self) {
            (MssqlChangeCaptureFamily::Cdc, Self::Scans) => {
                Ok(cdc::scans(reader, database_id, limit).await?.map(Point::Cdc))
            }
            (MssqlChangeCaptureFamily::Cdc, Self::Errors) => {
                Ok(cdc::errors(reader, database_id, limit).await?.map(Point::Cdc))
            }
            (MssqlChangeCaptureFamily::ChangeFeed, Self::Scans) => {
                Ok(change_feed::scans(reader, database_id, limit).await?.map(Point::ChangeFeed))
            }
            (MssqlChangeCaptureFamily::ChangeFeed, Self::Errors) => {
                Ok(change_feed::errors(reader, database_id, limit).await?.map(Point::ChangeFeed))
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
    reader: &mut impl SqlServerSession,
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
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_READER_QUERIES),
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

pub struct Capture {
    limit: usize,
    host: String,
    port: u16,
    context: Option<(Context, String)>,
    family: MssqlChangeCaptureFamily,
}
#[cfg(feature = "native-reads")]
pub(crate) fn templates(family: MssqlChangeCaptureFamily) -> Vec<String> {
    match family {
        MssqlChangeCaptureFamily::Cdc => {
            vec![cdc::sql::status(), cdc::sql::SCANS.to_owned(), cdc::sql::ERRORS.to_owned()]
        }
        MssqlChangeCaptureFamily::ChangeFeed => {
            vec![
                change_feed::sql::availability(),
                change_feed::sql::SCANS.to_owned(),
                change_feed::sql::ERRORS.to_owned(),
            ]
        }
    }
}

impl FrozenRequest for MssqlChangeCaptureFamily {
    type Capture = Capture;
    fn capture(self, Opening { budget, host, port, .. }: Opening) -> Result<Capture> {
        let limit = budget.max_snapshot_rows.min(MAX_ROWS) as usize;
        Ok(Capture { family: self, host, port, limit, context: None })
    }
}

impl Capture {
    async fn admit(io: &mut impl SqlServerSession, context: &Context) -> Result<()> {
        if context.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            crate::resources::reads::admission::admit_resources(io).await
        } else {
            crate::resources::reads::instance_admission::admit_instance_resources(io).await
        }
        .map_err(ReadError::into_error)
    }
}

#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = ChangeCaptureFrame;

    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<ChangeCaptureFrame> {
        self.context = None;
        let context = Context::read(io, &self.host, self.port).await?;
        require_owner(&context)?;
        let mut points = Vec::new();
        let mut sources = Vec::new();
        let status = match availability(self.family, io, &context).await {
            Ok(point) => {
                let status = Availability::from_point(&point)?;
                points.push((point, 1));
                sources.push(StateSourceCoverage::collected(self.family.sources()[0].into(), 1));
                Some(status)
            }
            Err(error) => {
                sources.push(crate::session::source_failure(self.family.sources()[0].into(), error, rights::STATE)?);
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
            Self::admit(io, &context).await?;
            let limit = remaining.min(maximum);
            let result = population.read(self.family, io, context.database_id, limit).await;
            match result {
                Ok(Changes { points: rows, limited, unread_counts }) => {
                    let mut coverage = StateSourceCoverage::observed(name.into(), rows.len() as u32, !limited)
                        .with_unread_counts(unread_counts);
                    if limited {
                        coverage.stopped = Some(CollectionStop::RowLimit);
                    }
                    sources.push(coverage);
                    points.extend(rows.into_iter().enumerate().map(|(index, row)| (row, index as u32 + 1)));
                }
                Err(error) => sources.push(crate::session::source_failure(name.into(), error, rights::STATE)?),
            }
        }
        let (until, _) = native_clock(io).await?;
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
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let (original, until) = self.context.as_ref().ok_or_else(invalid_data)?;
        let after = original.recheck(io, &self.host, self.port).await?;
        require_owner(&after)?;
        Ok(original.same_source(&after)
            && original.database_wide == after.database_wide
            && original.completed(&after).is_ok()
            && ObservationBounds::new(until, &after.activity.at).is_some())
    }
}
fn require_owner(context: &Context) -> Result<()> {
    context.require_server()?;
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
            status_source.and_then(StateSourceCoverage::failure).unwrap_or(ErrorCode::QueryFailed.into()),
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
    code.map(|code| StateSourceCoverage::unavailable(name.into(), SourceFailure::coded(code, rights::STATE), None))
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
    let supported = status.native_major >= 16
        || crate::platform::EngineEdition::from_native(status.native_edition)
            .is_ok_and(crate::platform::EngineEdition::is_managed);
    let code = if !supported || writable != Some(true) {
        Some(ErrorCode::Unsupported)
    } else if status.has_permission() != Some(true) {
        Some(ErrorCode::PermissionDenied)
    } else if !layout {
        Some(ErrorCode::Unsupported)
    } else {
        None
    };
    code.map(|code| StateSourceCoverage::unavailable(name.into(), SourceFailure::coded(code, rights::STATE), None))
}
