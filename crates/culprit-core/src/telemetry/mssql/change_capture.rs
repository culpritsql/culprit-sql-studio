//! Lend the concrete change-capture rows to their SQL Server owner. Raw export and replay
//! use the same family, source, position and clock checks.
use crate::facts::EngineFact;
#[cfg(test)]
use crate::facts::MssqlFact;
use crate::telemetry::{CapturedOperationalRead, CollectionDescription};
use crate::{Observation, ObservationBody};
use culprit_model::{Result, locate_error};
use culprit_mssql::operations::{
    cdc::{self, CdcReport},
    change_capture::{ChangeCapturePoint, ChangeCaptureRead, ChangeCaptureSample},
    change_feed::{self, ChangeFeedReport},
};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
use culprit_protocol::CollectionStop;
#[cfg(test)]
use culprit_protocol::NativeReadContext;
pub type RecordedChangeCaptureHistories =
    culprit_mssql::operations::change_capture::history::RecordedChangeCaptureHistories<CapturedOperationalRead>;

impl ChangeCaptureSample for Observation {
    fn change_capture_point(&self) -> Option<ChangeCapturePoint<'_>> {
        let ObservationBody::Engine(EngineFact::Mssql(fact)) = &self.body else { return None };
        fact.change_capture_point()
    }
}

impl CollectionDescription {
    fn change_capture_read(&self, family: MssqlChangeCaptureFamily, complete: bool) -> Result<ChangeCaptureRead<'_>> {
        let header = self.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        ChangeCaptureRead::from_snapshot(family, header, self.snapshot_read_context()?, &self.continuity, complete)
    }

    pub fn accepts_change_capture_point(&self, point: ChangeCapturePoint<'_>) -> bool {
        self.change_capture_read(point.family(), false).is_ok_and(|read| read.accepts_point(point))
    }
}

fn captured(read: &CapturedOperationalRead, family: MssqlChangeCaptureFamily) -> Result<ChangeCaptureRead<'_>> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    read.description.change_capture_read(family, read.read_complete)
}

pub fn validate_change_capture(read: &CapturedOperationalRead, family: MssqlChangeCaptureFamily) -> Result<()> {
    captured(read, family)?.validate(&read.observations)
}

pub fn cdc_from_capture(read: &CapturedOperationalRead) -> Result<CdcReport> {
    cdc::explain(captured(read, MssqlChangeCaptureFamily::Cdc)?, &read.observations)
}

pub fn change_feed_from_capture(read: &CapturedOperationalRead) -> Result<ChangeFeedReport> {
    change_feed::explain(captured(read, MssqlChangeCaptureFamily::ChangeFeed)?, &read.observations)
}

pub fn cdc_from_original<'a>(
    source: &CollectionDescription,
    observations: impl IntoIterator<Item = &'a Observation>,
    read_complete: bool,
) -> Result<CdcReport> {
    cdc::explain(source.change_capture_read(MssqlChangeCaptureFamily::Cdc, read_complete)?, observations)
}

pub fn change_feed_from_original<'a>(
    source: &CollectionDescription,
    observations: impl IntoIterator<Item = &'a Observation>,
    read_complete: bool,
) -> Result<ChangeFeedReport> {
    change_feed::explain(source.change_capture_read(MssqlChangeCaptureFamily::ChangeFeed, read_complete)?, observations)
}

#[cfg(test)]
mod cdc_point_tests;
#[cfg(test)]
mod change_feed_point_tests;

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
        let family = row.change_capture_point().unwrap().family();
        let partial = source.change_capture_read(family, false).unwrap();
        assert!(partial.validate([&row]).is_ok());
        assert!(TelemetryRecord::Operational(row.clone()).into_export(&source, engine.spec()).is_ok());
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
        assert!(partial.validate([&row]).is_err());
        match &row.body {
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCdc(_))) => {
                assert!(cdc_from_original(&source, [&row], false).is_err());
            }
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlChangeFeed(_))) => {
                assert!(change_feed_from_original(&source, [&row], false).is_err());
            }
            _ => panic!(),
        }
        assert!(TelemetryRecord::Operational(row).into_export(&source, engine.spec()).is_err());
    }
}
