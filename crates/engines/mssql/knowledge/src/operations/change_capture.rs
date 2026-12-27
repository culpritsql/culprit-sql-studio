use super::{
    cdc::{
        CdcReport, MAX_MSSQL_CDC_ERROR_ROWS, MAX_MSSQL_CDC_SCAN_ROWS, MSSQL_CDC_ERRORS_SOURCE, MSSQL_CDC_SCANS_SOURCE,
        MSSQL_CDC_STATUS_SOURCE, MssqlCdcObservation,
    },
    change_feed::{
        ChangeFeedReport, MAX_MSSQL_CHANGE_FEED_ERROR_ROWS, MAX_MSSQL_CHANGE_FEED_SCAN_ROWS,
        MSSQL_CHANGE_FEED_ERRORS_SOURCE, MSSQL_CHANGE_FEED_SCANS_SOURCE, MSSQL_CHANGE_FEED_STATUS_SOURCE,
        MssqlChangeFeedObservation,
    },
};
use crate::{
    dataset::MssqlDataset,
    facts::snapshot::{FactIn, OwnSource},
};
use culprit_model::SourceContinuity;
use culprit_model::{Counter, Result, SourceState, StateSourceCoverage, format, locate_error};
use culprit_protocol::{
    CollectionStop, NativeReadContext, ObservedSample,
    captured_snapshot::population,
    own_rows::HostRow,
    saved_report::{OwnRead, ReadRow},
};

pub mod history;
mod presentation;
pub use presentation::ChangeCaptureReports;

pub use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
pub trait ChangeCaptureSource: Copy {
    fn dataset(self) -> MssqlDataset;
    fn source(self) -> &'static str;
    fn sources(self) -> [&'static str; 3];
    fn maximum(self, population: usize) -> usize;
    fn has_valid_coverage(self, coverage: &[StateSourceCoverage]) -> bool;

    fn accepts_header<D: From<MssqlDataset> + PartialEq>(
        self,
        header: &culprit_protocol::StateSnapshotDescription<culprit_protocol::DatasetFields<D>>,
    ) -> bool {
        header.dataset == culprit_protocol::DatasetFields::Native(self.dataset().into())
            && header.is_valid()
            && self.has_valid_coverage(&header.sources)
    }
}

impl ChangeCaptureSource for MssqlChangeCaptureFamily {
    fn dataset(self) -> MssqlDataset {
        match self {
            Self::Cdc => MssqlDataset::Cdc,
            Self::ChangeFeed => MssqlDataset::ChangeFeed,
        }
    }
    fn source(self) -> &'static str {
        match self {
            Self::Cdc => "mssql-cdc",
            Self::ChangeFeed => "mssql-change-feed",
        }
    }
    fn sources(self) -> [&'static str; 3] {
        match self {
            Self::Cdc => [MSSQL_CDC_STATUS_SOURCE, MSSQL_CDC_SCANS_SOURCE, MSSQL_CDC_ERRORS_SOURCE],
            Self::ChangeFeed => {
                [MSSQL_CHANGE_FEED_STATUS_SOURCE, MSSQL_CHANGE_FEED_SCANS_SOURCE, MSSQL_CHANGE_FEED_ERRORS_SOURCE]
            }
        }
    }
    fn maximum(self, population: usize) -> usize {
        match (self, population) {
            (_, 0) => 1,
            (Self::Cdc, 1) => MAX_MSSQL_CDC_SCAN_ROWS,
            (Self::Cdc, 2) => MAX_MSSQL_CDC_ERROR_ROWS,
            (Self::ChangeFeed, 1) => MAX_MSSQL_CHANGE_FEED_SCAN_ROWS,
            (Self::ChangeFeed, 2) => MAX_MSSQL_CHANGE_FEED_ERROR_ROWS,
            _ => 0,
        }
    }
    fn has_valid_coverage(self, coverage: &[StateSourceCoverage]) -> bool {
        coverage.len() == 3
            && self.sources().iter().enumerate().all(|(index, name)| {
                coverage.iter().any(|source| source.source == *name && source.records as usize <= self.maximum(index))
            })
    }
}

/// A native row and its coordinates in the authenticated original.
pub struct ChangeCaptureFrame {
    pub family: MssqlChangeCaptureFamily,
    pub context: NativeReadContext,
    pub sources: Vec<StateSourceCoverage>,
    pub records: Vec<ChangeCaptureRecord>,
}

pub enum ChangeCaptureRecord {
    Cdc(MssqlCdcObservation),
    ChangeFeed(MssqlChangeFeedObservation),
}

pub(super) struct ChangeCaptureRow<'a, T> {
    pub source: &'a str,
    pub key: &'a str,
    pub point: T,
}

pub struct ChangeCaptureRead<'s> {
    family: MssqlChangeCaptureFamily,
    context: NativeReadContext,
    sources: &'s [StateSourceCoverage],
    read_complete: bool,
}

impl<'s> ChangeCaptureRead<'s> {
    pub fn from_snapshot<D: From<MssqlDataset> + PartialEq>(
        family: MssqlChangeCaptureFamily,
        header: &'s culprit_protocol::StateSnapshotDescription<culprit_protocol::DatasetFields<D>>,
        context: NativeReadContext,
        continuity: &SourceContinuity,
        read_complete: bool,
    ) -> Result<Self> {
        if *continuity != SourceContinuity::Unverified
            || context.target.engine() != crate::ID
            || !context.has_qualified_local_owner()
            || !family.accepts_header(header)
            || !super::same_time(&context.observed_from, &header.observed_from)
            || !super::same_time(&context.observed_until, &header.observed_until)
        {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { family, context, sources: &header.sources, read_complete })
    }

    /// The intrinsic maximum bounds a native query. Each original can declare a smaller population.
    pub fn accepts_point(&self, point: ChangeCapturePoint<'_>) -> bool {
        self.coordinates(point).is_ok()
    }

    fn coordinates<'a>(&self, point: ChangeCapturePoint<'a>) -> Result<PointCoordinates<'a>> {
        let coordinates = point.coordinates()?;
        if self.family != point.family()
            || !coordinates.matches_read(&self.context)
            || !self.sources.iter().any(|coverage| {
                coverage.source == coordinates.source
                    && matches!(coverage.state, SourceState::Collected | SourceState::Partial)
                    && coordinates.position <= coverage.records
            })
        {
            return Err(locate_error!(invalid()));
        }
        Ok(coordinates)
    }

    /// The rows of a whole capture. They agree with each other and with the read, or none of them counts.
    fn qualify<'a, T: 'a, Row: HostRow>(
        &self,
        rows: &[ReadRow<'a, FactIn<Row>>],
        select: impl Fn(ChangeCapturePoint<'a>) -> Option<&'a T>,
    ) -> Result<(NativeReadContext, Vec<ChangeCaptureRow<'a, &'a T>>)> {
        let mut selected = Vec::new();
        let mut original = None;
        let keys = rows.iter().map(|row| {
            let ObservedSample { source, key, .. } = row.sample;
            let point = row.own()?.change_capture_point().ok_or_else(|| locate_error!(invalid()))?;
            let coordinates = self.coordinates(point)?;
            if source.as_str() != coordinates.source
                || key != coordinates.key
                || original.is_some_and(|(id, context)| id != coordinates.database_id || context != coordinates.context)
            {
                return Err(locate_error!(invalid()));
            }
            original = Some((coordinates.database_id, coordinates.context));
            let point = select(point).ok_or_else(|| locate_error!(invalid()))?;
            selected.push(ChangeCaptureRow { source: source.as_str(), key, point });
            Ok((source.as_str(), key))
        });
        population::validate(self.sources, self.read_complete, keys, None).map_err(|_| locate_error!(invalid()))?;
        Ok((original.map_or(&self.context, |(_, context)| context).clone(), selected))
    }
}

/// The rows of one feature in a capture that the host lends, with the place and the time of the read.
pub(super) fn lent_rows<'a, T: 'a, Row: HostRow>(
    read: &OwnRead<'a, FactIn<Row>>,
    family: MssqlChangeCaptureFamily,
    select: impl Fn(ChangeCapturePoint<'a>) -> Option<&'a T>,
) -> Result<(NativeReadContext, Vec<ChangeCaptureRow<'a, &'a T>>)> {
    let header = read.header();
    let context = read.context.clone();
    ChangeCaptureRead::from_snapshot(family, &header, context, read.continuity, read.is_complete())?
        .qualify(&read.rows, select)
}

#[derive(Clone, Copy)]
pub enum ChangeCapturePoint<'a> {
    Cdc(&'a MssqlCdcObservation),
    ChangeFeed(&'a MssqlChangeFeedObservation),
}

impl<'a> ChangeCapturePoint<'a> {
    pub fn family(self) -> MssqlChangeCaptureFamily {
        match self {
            Self::Cdc(_) => MssqlChangeCaptureFamily::Cdc,
            Self::ChangeFeed(_) => MssqlChangeCaptureFamily::ChangeFeed,
        }
    }

    fn coordinates(self) -> Result<PointCoordinates<'a>> {
        Ok(match self {
            Self::Cdc(point) => PointCoordinates {
                source: point.source(),
                key: point.key()?,
                context: &point.context,
                database_id: point.database_id,
                position: point.position,
            },
            Self::ChangeFeed(point) => PointCoordinates {
                source: point.source(),
                key: point.key()?,
                context: &point.context,
                database_id: point.database_id,
                position: point.position,
            },
        })
    }
}

struct PointCoordinates<'a> {
    source: &'static str,
    key: String,
    context: &'a NativeReadContext,
    database_id: u32,
    position: u32,
}

impl PointCoordinates<'_> {
    fn matches_read(&self, read: &NativeReadContext) -> bool {
        self.context.target == read.target
            && self.context.partition == read.partition
            && super::same_time(&self.context.observed_from, &read.observed_from)
            && super::same_time(&self.context.observed_until, &read.observed_until)
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

/// A recorded counter as a report prints it.
pub(super) fn digits(value: Counter) -> String {
    format::digits(value.into())
}

pub(super) fn local_time(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(culprit_model::time::valid_local_time)
}
pub(super) fn lsn(value: &Option<String>) -> bool {
    value.as_ref().is_none_or(|value| {
        !value.is_empty() && value.len() <= 23 && value.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b':')
    })
}

pub fn point_fits_source(point: ChangeCapturePoint<'_>, source: &impl OwnSource) -> bool {
    let (Some(header), Ok(context)) = (source.operational_header(), source.operational_context()) else { return false };
    ChangeCaptureRead::from_snapshot(point.family(), header, context, source.continuity(), false)
        .is_ok_and(|read| read.accepts_point(point))
}

#[cfg(test)]
mod tests;
