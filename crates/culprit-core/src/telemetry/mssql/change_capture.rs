//! Closed native log-capture families share scope and retained-row admission, never their native data.
use super::{
    CollectionDescription, MssqlCdcObservation, MssqlChangeFeedObservation, NativeReadContext, ObservationBody,
    SnapshotDataset, cdc_point_fits_source, change_feed_point_fits_source,
};
use crate::Observation;
use crate::telemetry::StateSnapshotDescription;
mod history;
pub use history::RecordedChangeCaptureHistories;

pub use culprit_mssql::operations::change_capture::MssqlChangeCaptureFamily;

pub fn valid_change_capture_header(family: MssqlChangeCaptureFamily, header: &StateSnapshotDescription) -> bool {
    header.dataset == SnapshotDataset::Mssql(family.dataset())
        && header.is_valid()
        && family.has_valid_coverage(&header.sources)
}

/// Borrows only existing typed original rows; neither serialized JSON nor matching display text adds proof.
pub enum MssqlChangeCapturePoint<'a> {
    Cdc(&'a MssqlCdcObservation),
    ChangeFeed(&'a MssqlChangeFeedObservation),
}
impl<'a> MssqlChangeCapturePoint<'a> {
    pub fn from_row(row: &'a crate::Observation, family: MssqlChangeCaptureFamily) -> Option<Self> {
        if !row.is_valid() {
            return None;
        }
        match (&row.body, family) {
            (
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCdc(
                    point,
                ))),
                MssqlChangeCaptureFamily::Cdc,
            ) => Some(Self::Cdc(point)),
            (
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlChangeFeed(point),
                )),
                MssqlChangeCaptureFamily::ChangeFeed,
            ) => Some(Self::ChangeFeed(point)),
            _ => None,
        }
    }
    pub fn context(&self) -> &'a NativeReadContext {
        match self {
            Self::Cdc(point) => &point.context,
            Self::ChangeFeed(point) => &point.context,
        }
    }
    pub fn database_id(&self) -> u32 {
        match self {
            Self::Cdc(point) => point.database_id,
            Self::ChangeFeed(point) => point.database_id,
        }
    }
    pub fn position(&self) -> u32 {
        match self {
            Self::Cdc(point) => point.position,
            Self::ChangeFeed(point) => point.position,
        }
    }
    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::Cdc(point) => cdc_point_fits_source(point, source),
            Self::ChangeFeed(point) => change_feed_point_fits_source(point, source),
        }
    }
}
