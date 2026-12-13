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
    valid_counter,
};
use crate::dataset::MssqlDataset;
use culprit_model::{Result, SourceState, StateSourceCoverage, locate_error};
use culprit_protocol::{CollectionStop, NativeReadContext};
use std::collections::{BTreeMap, BTreeSet};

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

pub struct ChangeCaptureRow<'a, T> {
    pub source: &'a str,
    pub key: &'a str,
    pub point: &'a T,
}

pub struct ChangeCaptureRead<'a> {
    pub context: NativeReadContext,
    pub sources: &'a [StateSourceCoverage],
    pub read_complete: bool,
}

impl ChangeCaptureRead<'_> {
    pub(super) fn qualify<'a, T>(
        &self,
        family: MssqlChangeCaptureFamily,
        rows: &[ChangeCaptureRow<'a, T>],
        native_point: impl Fn(&'a T) -> ChangeCapturePoint<'a>,
    ) -> Result<NativeReadContext> {
        if self.context.target.engine() != crate::ID
            || !self.context.has_qualified_local_owner()
            || !family.has_valid_coverage(self.sources)
            || self.sources.iter().any(|source| !source.is_valid())
        {
            return Err(locate_error!(invalid()));
        }
        let mut sources =
            self.sources.iter().map(|source| (source.source.as_str(), (source, 0usize))).collect::<BTreeMap<_, _>>();
        let mut keys = BTreeSet::new();
        let mut original = None;
        for row in rows {
            let Some((coverage, count)) = sources.get_mut(row.source) else {
                return Err(locate_error!(invalid()));
            };
            let point = native_point(row.point).coordinates()?;
            if row.source != point.source
                || row.key != point.key
                || !point.matches_read(&self.context)
                || !matches!(coverage.state, SourceState::Collected | SourceState::Partial)
                || point.position > coverage.records
                || !keys.insert((row.source, row.key))
                || original.is_some_and(|(id, context)| id != point.database_id || context != point.context)
            {
                return Err(locate_error!(invalid()));
            }
            original = Some((point.database_id, point.context));
            *count += 1;
        }
        if sources.values().any(|(source, count)| {
            *count > source.records as usize || self.read_complete && *count != source.records as usize
        }) {
            return Err(locate_error!(invalid()));
        }
        Ok(original.map(|(_, context)| context).unwrap_or(&self.context).clone())
    }
}

pub(super) enum ChangeCapturePoint<'a> {
    Cdc(&'a MssqlCdcObservation),
    ChangeFeed(&'a MssqlChangeFeedObservation),
}

impl<'a> ChangeCapturePoint<'a> {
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

pub(super) fn counter(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(valid_counter)
}
pub(super) fn local_time(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(culprit_model::time::valid_local_time)
}
pub(super) fn lsn(value: &Option<String>) -> bool {
    value.as_ref().is_none_or(|value| {
        !value.is_empty() && value.len() <= 23 && value.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b':')
    })
}
