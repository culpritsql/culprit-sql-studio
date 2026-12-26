//! Rows of change data capture and of the change feed, saved and read again.
use crate::{
    ObservationBody,
    facts::{EngineFact, MssqlFact},
    telemetry::CollectionDescription,
};
use culprit_model::Result;
use culprit_mssql::operations::{
    cdc,
    change_capture::{ChangeCaptureSample, recorded_read},
    change_feed,
};
use culprit_protocol::NativeReadContext;

mod cdc_point_tests;
mod cdc_tests;
mod change_feed_point_tests;
mod change_feed_tests;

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
        let partial = recorded_read(&source, family, false).unwrap();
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
                assert!(cdc::explain_rows(&source, [&row], false).is_err());
            }
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlChangeFeed(_))) => {
                assert!(change_feed::explain_rows(&source, [&row], false).is_err());
            }
            _ => panic!(),
        }
        assert!(TelemetryRecord::Operational(row).into_export(&source, engine.spec()).is_err());
    }
}
