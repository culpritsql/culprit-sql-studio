//! A read of the scheduled events is bound whole or not at all.
use super::bind_mysql_frozen;
use crate::mysql::scheduled_events::check_event_wire_size;
use culprit_core::telemetry::{CollectionRequest, CollectionSelection, SnapshotDataset};
use culprit_model::{DatabaseIdentity, StateSourceCoverage, UtcInstant};
use culprit_mysql_knowledge::{
    frozen_capture::FrozenCapture,
    jobs::{
        EventAcquisition, MysqlEventCatalogLayout, MysqlEventSchedulerSetting, MysqlEventStatus, MysqlEventType,
        MysqlEventsMetadata, MysqlScheduledEvent, SOURCE,
    },
    reads::ReadRow,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, NativeReadContext, Sample, SourcePartition,
};

fn event(name: &str) -> Sample<MysqlScheduledEvent> {
    let row = MysqlScheduledEvent {
        observed_at: UtcInstant::parse("2026-11-20T12:00:01Z").unwrap(),
        schema: "shop".into(),
        name: name.into(),
        status: Some(MysqlEventStatus::Disabled),
        event_type: Some(MysqlEventType::Recurring),
        time_zone: Some("SYSTEM".into()),
        interval_value: Some("1".into()),
        interval_field: Some("DAY".into()),
        execute_at_without_offset: None,
        starts_without_offset: None,
        ends_without_offset: None,
        last_started_without_offset: None,
        created_without_offset: Some("2026-11-20T10:00:00".into()),
        altered_without_offset: None,
    };
    let source = culprit_model::SourceId::parse(SOURCE).unwrap();
    Sample { source, key: row.key().unwrap(), observed_at: row.observed_at.clone(), row }
}

fn acquired_events() -> EventAcquisition {
    let server = culprit_mysql_knowledge::instance::resource(
        culprit_mysql_knowledge::reads::Flavor::Mysql,
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    );
    let acquisition = EventAcquisition {
        context: NativeReadContext {
            target: DatabaseIdentity::server(culprit_mysql_knowledge::ID, "shop", "fixture.invalid", 3306, None).into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(server.unwrap()),
                epoch: Some("native-process".into()),
            },
            observed_from: "2026-11-20T12:00:00Z".into(),
            observed_until: "2026-11-20T12:00:02Z".into(),
            database_writable: Some(true),
        },
        metadata: MysqlEventsMetadata {
            scheduler_setting: Some(MysqlEventSchedulerSetting::Off),
            scheduler_observed_at: "2026-11-20T12:00:00Z".into(),
            database_event_visibility: true,
            layout: MysqlEventCatalogLayout::Available,
            session_time_zone: Some("+00:00".into()),
            database_writable: true,
        },
        sources: vec![StateSourceCoverage::collected(SOURCE.into(), 2)],
        observations: vec![event("nightly"), event("weekly")],
    };
    assert!(acquisition.is_valid());
    acquisition
}

#[test]
fn the_scan_and_retained_bindings_cannot_replace_the_native_event_sample_clock() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Jobs),
        budget: CollectionBudget::default(),
    };
    let mut acquisition = acquired_events();
    check_event_wire_size(&acquisition, &request.budget).unwrap();
    // Both timestamps are inside the native read. Only one belongs to this event.
    acquisition.observations[0].observed_at = UtcInstant::parse("2026-11-20T12:00:02Z").unwrap();
    assert!(!acquisition.is_valid());
    let scan = check_event_wire_size(&acquisition, &request.budget);
    let retained = bind_mysql_frozen(FrozenCapture::ScheduledEvents(Box::new(acquisition)), &request);
    for failure in [scan.err(), retained.err()] {
        assert_eq!(CollectionStop::from_error(&failure.unwrap()), CollectionStop::InvalidPage);
    }
}

#[test]
fn retained_event_capture_rejects_the_whole_original_when_the_wire_budget_is_too_small() {
    let acquisition = acquired_events();
    let mut request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Jobs),
        budget: CollectionBudget { total_bytes: 1024, page_bytes: 1024, ..Default::default() },
    };
    request.budget.validate().unwrap();
    let error =
        bind_mysql_frozen(FrozenCapture::ScheduledEvents(Box::new(acquisition.clone())), &request).err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::ByteLimit);
    request.budget = CollectionBudget::default();
    let frame = bind_mysql_frozen(FrozenCapture::ScheduledEvents(Box::new(acquisition)), &request).unwrap();
    assert_eq!(frame.records.len(), 2);
}
