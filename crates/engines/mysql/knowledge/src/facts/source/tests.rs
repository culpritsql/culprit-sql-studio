use super::*;
use crate::jobs::{MysqlEventCatalogLayout, MysqlEventSchedulerSetting, MysqlEventsMetadata, SOURCE};
use culprit_model::{
    DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
use culprit_protocol::{SourcePartition, own_rows::test_support::SavedRead};

type Fact = MysqlFact<(), (), ActivityBlockingFocusResult<()>>;
type Read = SavedRead<MysqlCaptureDataset>;

const AT: &str = "2026-01-02T03:04:00Z";

fn events() -> Fact {
    let metadata = MysqlEventsMetadata {
        scheduler_setting: Some(MysqlEventSchedulerSetting::Off),
        scheduler_observed_at: AT.into(),
        database_event_visibility: true,
        layout: MysqlEventCatalogLayout::Available,
        session_time_zone: Some("+00:00".into()),
        database_writable: true,
    };
    Fact::MysqlEventsScope { metadata: Box::new(metadata) }
}

fn saved() -> Read {
    let server = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("mysql-server").qualified("server_uuid", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        native: NativeIdentity::new("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
    };
    SavedRead {
        target: DatabaseIdentity::server(crate::ID, "shop", "db.example.test", 3306, None).into(),
        partition: SourcePartition::InstanceLocal { member: Some(server), epoch: Some("native-process".into()) },
        source: SOURCE.into(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Jobs,
            observed_from: AT.into(),
            observed_until: "2026-01-02T03:04:01Z".into(),
            records: 0,
            sources: vec![StateSourceCoverage::observed(SOURCE.into(), 0, true)],
        },
        continuity: SourceContinuity::Unverified,
        bare: false,
    }
}

#[test]
fn a_read_of_the_events_answers_only_a_question_about_all_of_them() {
    let answers = |read: &Read, selected: Selected<'_, (), Fact>| {
        events().matches_selection_scope(read, &read.snapshot, &CollectionSubject::Database, selected)
    };
    let mut read = saved();
    assert!(answers(&read, Selected::Everything));
    assert!(!answers(&read, Selected::Target(&events())), "nobody can choose one event");
    read.source = "performance_schema.threads".into();
    assert!(!answers(&read, Selected::Everything));
}
