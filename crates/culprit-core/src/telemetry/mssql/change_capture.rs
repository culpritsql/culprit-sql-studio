//! Attach SQL Server's typed change-capture interpreter to the original host receipt.

use crate::facts::{EngineFact, MssqlFact};
use crate::telemetry::{CapturedOperationalRead, CollectionDescription};
use crate::{Observation, ObservationBody};
use culprit_model::{Result, SourceContinuity, locate_error};
use culprit_mssql::operations::change_capture::ChangeCaptureSource;
use culprit_mssql::operations::{
    cdc::{self, CdcReport},
    change_capture::{ChangeCaptureRead, ChangeCaptureRow},
    change_feed::{self, ChangeFeedReport},
};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_protocol::CollectionStop;
#[cfg(test)]
use culprit_protocol::NativeReadContext;
pub type RecordedChangeCaptureHistories =
    culprit_mssql::operations::change_capture::history::RecordedChangeCaptureHistories<CapturedOperationalRead>;

pub fn cdc_from_capture(read: &CapturedOperationalRead) -> Result<CdcReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    cdc_from_original(&read.description, &read.observations.iter().collect::<Vec<_>>(), read.read_complete)
}

pub fn change_feed_from_capture(read: &CapturedOperationalRead) -> Result<ChangeFeedReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    change_feed_from_original(&read.description, &read.observations.iter().collect::<Vec<_>>(), read.read_complete)
}

pub fn cdc_from_original(
    source: &CollectionDescription,
    observations: &[&Observation],
    read_complete: bool,
) -> Result<CdcReport> {
    let read = capture_read(source, MssqlChangeCaptureFamily::Cdc, read_complete)?;
    let rows = native_rows(observations, |fact| match fact {
        MssqlFact::MssqlCdc(point) => Some(point.as_ref()),
        _ => None,
    })?;
    cdc::explain(read, &rows)
}

pub fn change_feed_from_original(
    source: &CollectionDescription,
    observations: &[&Observation],
    read_complete: bool,
) -> Result<ChangeFeedReport> {
    let read = capture_read(source, MssqlChangeCaptureFamily::ChangeFeed, read_complete)?;
    let rows = native_rows(observations, |fact| match fact {
        MssqlFact::MssqlChangeFeed(point) => Some(point.as_ref()),
        _ => None,
    })?;
    change_feed::explain(read, &rows)
}

fn capture_read(
    source: &CollectionDescription,
    family: MssqlChangeCaptureFamily,
    read_complete: bool,
) -> Result<ChangeCaptureRead<'_>> {
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let context = source.snapshot_read_context()?;
    if source.continuity != SourceContinuity::Unverified || !family.accepts_header(header) {
        return Err(locate_error!(invalid()));
    }
    Ok(ChangeCaptureRead { context, sources: &header.sources, read_complete })
}

fn native_rows<'a, T>(
    observations: &[&'a Observation],
    select: impl Fn(&'a MssqlFact) -> Option<&'a T>,
) -> Result<Vec<ChangeCaptureRow<'a, T>>> {
    observations
        .iter()
        .map(|&row| {
            let ObservationBody::Engine(EngineFact::Mssql(fact)) = &row.body else {
                return Err(locate_error!(invalid()));
            };
            if !row.is_valid() {
                return Err(locate_error!(invalid()));
            }
            let point = select(fact).ok_or_else(|| locate_error!(invalid()))?;
            Ok(ChangeCaptureRow { source: row.source.as_str(), key: &row.key, point })
        })
        .collect()
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod cdc_tests;
#[cfg(test)]
mod change_feed_tests;

#[cfg(test)]
fn test_context() -> NativeReadContext {
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    use culprit_protocol::SourcePartition;
    NativeReadContext {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "db",
            "original.invalid",
            1433,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("machine"),
                native: NativeIdentity::new("member"),
            }),
            epoch: Some("original-process-and-db".into()),
        },
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        database_writable: Some(true),
    }
}

#[test]
fn raw_export_and_replay_require_a_position_inside_each_declared_change_capture_source() {
    use crate::telemetry::TelemetryRecord;
    let roster = culprit_portable_roster::builtin_roster();
    for (source, mut rows) in [cdc_tests::original(), change_feed_tests::original()] {
        let engine = crate::test_support::engine(&roster, &source.target.engine());
        let mut row = rows.pop().unwrap();
        let coverage = source
            .observation
            .snapshot()
            .unwrap()
            .sources
            .iter()
            .find(|coverage| coverage.source == row.source.as_str())
            .unwrap();
        assert_eq!(coverage.records, 1);
        assert!(TelemetryRecord::Operational(row.clone()).for_export(&source, engine.spec()).is_ok());
        let ObservationBody::Engine(EngineFact::Mssql(fact)) = &mut row.body else { panic!() };
        row.key = match fact {
            MssqlFact::MssqlCdc(point) => {
                point.position = 2;
                point.key().unwrap()
            }
            MssqlFact::MssqlChangeFeed(point) => {
                point.position = 2;
                point.key().unwrap()
            }
            _ => panic!(),
        };
        assert!(row.is_valid(), "the native key and intrinsic row limit still agree");
        match &row.body {
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCdc(_))) => {
                assert!(cdc_from_original(&source, &[&row], false).is_err());
            }
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlChangeFeed(_))) => {
                assert!(change_feed_from_original(&source, &[&row], false).is_err());
            }
            _ => panic!(),
        }
        assert!(TelemetryRecord::Operational(row).for_export(&source, engine.spec()).is_err());
    }
}
