use super::fixture::Fixture;
use culprit_model::CaptureIdentity;
use culprit_protocol::SourcePartition;

use crate::capture_fixtures::galera::GaleraCase;
use culprit_core::telemetry::*;
use culprit_core::{EngineReport, EngineReportKind};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_mysql_knowledge::own_reports::{MysqlReport, MysqlReportKind};
#[tokio::test]
async fn galera_native_member_roles_queues_and_unknown_totals_replay_one_canonical_report() {
    for case in GaleraCase::ALL {
        let (source, records) = crate::capture_fixtures::galera::galera_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let before = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        let kind = EngineReportKind::Mysql(MysqlReportKind::Galera);
        let roster = culprit_portable_roster::builtin_roster();
        let analysis = culprit_workspace::collected_resources::engine_report_in(&capture, &roster, kind).unwrap();
        let EngineReport::Mysql(MysqlReport::Galera(reports)) = &analysis.report else { panic!("another report") };
        let [report] = reports.as_slice() else { panic!("one capture is one report") };
        let expected = crate::capture_fixtures::galera::galera_report(&source, &records);
        assert_eq!(serde_json::to_value(report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(analysis.context.source, source);
        assert_eq!(fixture.recovery_object_reads(), before);
        assert_eq!(report.observed_rows, records.len() as u32);
        assert_eq!(report.original.as_ref().unwrap().context.database_writable, None);
    }
}
#[tokio::test]
async fn galera_raw_original_rejects_foreign_group_member_scope_clock_and_async_relabelling() {
    let (source, records) = crate::capture_fixtures::galera::galera_evidence(GaleraCase::Queued);
    for change in ["disabled", "member", "clock", "dataset", "generic"] {
        let mut altered = source.clone();
        if change == "member" {
            let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut altered.partition else { panic!() };
            member.native.id = "foreign".into();
        } else {
            let SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope:
                    Some(culprit_core::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::GaleraScope {
                        metadata,
                    })),
            } = &mut altered.observation
            else {
                panic!()
            };
            match change {
                "disabled" => metadata.enabled = Some(false),
                "clock" => snapshot.observed_until = snapshot.observed_from.clone(),
                "dataset" => snapshot.dataset = SnapshotDataset::Replication,
                "generic" => altered.observation = SourceObservation::plain_snapshot(snapshot.clone()),
                _ => unreachable!(),
            }
        }
        assert!(
            records.iter().all(|row| ExportedRecord::new(
                &altered,
                &CaptureIdentity { observation_id: "original".into(), revision: None },
                row.clone()
            )
            .is_err()),
            "{change}"
        );
    }
}
