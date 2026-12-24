use super::MysqlEventsSnapshot;
use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription};
use crate::telemetry::{ExportedRecord, TelemetryRecord};
use culprit_model::{CaptureIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_model::{SourceContinuity, StateSourceCoverage};
use culprit_mysql_knowledge::jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE;
use culprit_mysql_knowledge::jobs::{
    MysqlEventCatalogLayout, MysqlEventSchedulerSetting, MysqlEventStatus, MysqlEventType, MysqlEventsMetadata,
    MysqlScheduledEvent,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
fn read() -> MysqlEventsSnapshot {
    let point = MysqlScheduledEvent {
        observed_at: culprit_model::UtcInstant::parse("2026-11-20T12:00:01Z").unwrap(),
        schema: "shop".into(),
        name: "nightly".into(),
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
    let row = crate::Observation::sample(
        MYSQL_SCHEDULED_EVENTS_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlScheduledEvent(
            Box::new(point),
        ))),
    );
    MysqlEventsSnapshot {
        context: NativeReadContext {
            target: culprit_model::identity::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MYSQL,
                "shop",
                "fixture.invalid",
                3306,
                None,
            )
            .into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MYSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("mysql-server")
                        .qualified("server_uuid", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                    native: NativeIdentity::new("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                }),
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
        sources: vec![StateSourceCoverage::collected(MYSQL_SCHEDULED_EVENTS_SOURCE.into(), 1)],
        observations: vec![row],
    }
}
fn source(read: &MysqlEventsSnapshot) -> CollectionDescription {
    CollectionDescription {
        target: read.context.target.clone(),
        partition: read.context.partition.clone(),
        source: MYSQL_SCHEDULED_EVENTS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Jobs,
                observed_from: read.context.observed_from.clone(),
                observed_until: read.context.observed_until.clone(),
                records: read.sources.iter().map(|coverage| coverage.records).sum(),
                sources: read.sources.clone(),
            },
            crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlEventsScope {
                metadata: Box::new(read.metadata.clone()),
            }),
        ),
    }
}

fn acquired_events() -> culprit_mysql_knowledge::jobs::EventAcquisition {
    use culprit_mysql_knowledge::jobs::EventAcquisition;
    use culprit_protocol::Sample;

    let original = read();
    let observation = original.observations.into_iter().next().unwrap();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlScheduledEvent(
        event,
    ))) = observation.body
    else {
        panic!("native scheduled event")
    };
    let mut second_event = (*event).clone();
    second_event.name = "weekly".into();
    let second_key = second_event.key().unwrap();
    let source = culprit_model::SourceId::parse(observation.source.as_ref()).unwrap();
    let observations = vec![
        Sample { source: source.clone(), key: observation.key, observed_at: event.observed_at.clone(), row: *event },
        Sample { source, key: second_key, observed_at: second_event.observed_at.clone(), row: second_event },
    ];
    let acquisition = EventAcquisition {
        context: original.context,
        metadata: original.metadata,
        sources: vec![StateSourceCoverage::collected(MYSQL_SCHEDULED_EVENTS_SOURCE.into(), 2)],
        observations,
    };
    assert!(acquisition.is_valid_read(true));
    acquisition
}

#[test]
fn the_scan_and_retained_bindings_cannot_replace_the_native_event_sample_clock() {
    use crate::read_adapter::bind_mysql_frozen;
    use crate::telemetry::{CollectionRequest, CollectionSelection};
    use culprit_mysql_knowledge::frozen_capture::FrozenCapture;
    use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject};

    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Jobs),
        budget: CollectionBudget::default(),
    };
    let mut acquisition = acquired_events();
    super::check_mysql_event_wire_size(&acquisition, &request.budget).unwrap();
    // Both timestamps are inside the native read. Only one belongs to this event.
    acquisition.observations[0].observed_at = culprit_model::UtcInstant::parse("2026-11-20T12:00:02Z").unwrap();
    assert!(!acquisition.is_valid_read(true));
    let scan = super::check_mysql_event_wire_size(&acquisition, &request.budget);
    let retained = bind_mysql_frozen(FrozenCapture::ScheduledEvents(Box::new(acquisition)), &request);
    for failure in [scan.err(), retained.err()] {
        assert_eq!(CollectionStop::from_error(&failure.unwrap()), CollectionStop::InvalidPage);
    }
}

#[test]
fn retained_event_capture_rejects_the_whole_original_when_the_wire_budget_is_too_small() {
    use crate::read_adapter::bind_mysql_frozen;
    use crate::telemetry::{CollectionRequest, CollectionSelection};
    use culprit_mysql_knowledge::frozen_capture::FrozenCapture;
    use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject};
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

#[test]
fn original_native_owner_context_and_null_last_start_roundtrip_without_a_result_or_event_incarnation() {
    let read = read();
    assert!(read.is_valid_read(true));
    let source = source(&read);
    use crate::facts::{EngineFact, MysqlFact};
    let EngineFact::Mysql(MysqlFact::ScheduledEvents { snapshot, read_complete: true }) =
        EngineFact::jobs_from_source(&source, read.observations.clone(), true).unwrap()
    else {
        panic!("complete event inventory")
    };
    let recovered = *snapshot;
    assert_eq!(read, recovered);
    let encoded = serde_json::to_string(&recovered).unwrap();
    let decoded: MysqlEventsSnapshot = serde_json::from_str(&encoded).unwrap();
    assert!(decoded.is_valid_read(true));
    assert!(!encoded.contains("success"));
    assert!(!encoded.contains("run_id"));
    assert_eq!(source.target.database().unwrap().incarnation, None);
}
#[test]
fn raw_export_refuses_foreign_vendor_scope_clock_schema_and_source_even_with_coherent_coverage() {
    let roster = culprit_portable_roster::builtin_roster();
    let read = read();
    let original = source(&read);
    for wrong in ["vendor", "member", "epoch", "dataset", "source", "schema", "clock"] {
        let mut source = original.clone();
        let mut row = read.observations[0].clone();
        match wrong {
            "vendor" => {
                let CollectionTarget::Database(database) = &mut source.target else { unreachable!() };
                database.engine = culprit_portable_roster::engine_ids::POSTGRES;
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    unreachable!()
                };
                member.engine = culprit_portable_roster::engine_ids::POSTGRES;
            }
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    unreachable!()
                };
                member.kind = SharedResourceKind::Node;
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { unreachable!() };
                *epoch = None;
            }
            "source" => {
                source.source = "foreign".into();
                row.source = "foreign".into();
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlEventsScope { .. })),
                } = &mut source.observation
                else {
                    unreachable!()
                };
                snapshot.sources[0].source = "foreign".into();
            }
            "dataset" => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlEventsScope { .. })),
                } = &mut source.observation
                else {
                    unreachable!()
                };
                snapshot.dataset = SnapshotDataset::Operational;
            }
            "schema" | "clock" => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                    crate::facts::MysqlFact::MysqlScheduledEvent(point),
                )) = &mut row.body
                else {
                    unreachable!()
                };
                if wrong == "schema" {
                    point.schema = "another".into()
                } else {
                    point.observed_at = culprit_model::UtcInstant::parse("2026-11-20T13:00:00Z").unwrap()
                };
                row.key = point.key().unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            ExportedRecord::new_in(
                &source,
                &CaptureIdentity { observation_id: "original".into(), revision: None },
                TelemetryRecord::Operational(row),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err(),
            "{wrong}"
        );
    }
}
#[test]
fn body_gaps_and_duplicate_event_names_cannot_change_native_population_or_complete_history() {
    let mut read = read();
    read.observations.clear();
    assert!(read.is_valid_read(false));
    assert!(!read.is_valid_read(true));
    let mut read = super::tests::read();
    read.observations.push(read.observations[0].clone());
    read.sources[0].records = 2;
    assert!(!read.is_valid_read(false));
}
#[test]
fn unproven_visibility_unknown_native_states_and_denial_remain_distinct_from_known_empty_catalog() {
    let mut read = read();
    read.metadata.database_event_visibility = false;
    assert!(!read.is_valid_read(true));
    read.sources[0] = StateSourceCoverage::observed(MYSQL_SCHEDULED_EVENTS_SOURCE.into(), 1, false);
    assert!(read.is_valid_read(true));
    read.observations.clear();
    read.sources[0] = StateSourceCoverage::observed(MYSQL_SCHEDULED_EVENTS_SOURCE.into(), 0, false);
    assert!(read.is_valid_read(true));
    read.metadata.layout = MysqlEventCatalogLayout::PermissionDenied;
    assert!(!read.is_valid_read(true));
    read.sources[0] = StateSourceCoverage::unavailable(
        MYSQL_SCHEDULED_EVENTS_SOURCE.into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    );
    assert!(read.is_valid_read(true));
}
#[test]
fn local_catalog_timestamps_never_accept_utc_offsets_and_native_nulls_are_not_zero_dates() {
    let mut read = read();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlScheduledEvent(
        event,
    ))) = &mut read.observations[0].body
    else {
        unreachable!()
    };
    assert!(event.last_started_without_offset.is_none());
    event.last_started_without_offset = Some("2026-11-20T12:00:00Z".into());
    assert!(!event.is_valid());
    event.last_started_without_offset = Some("0000-00-00T00:00:00".into());
    assert!(!event.is_valid());
}

#[test]
fn the_recorded_scope_makes_the_capture_a_jobs_read() {
    use crate::telemetry::{CollectionRequest, CollectionSelection};
    let source = source(&read());
    crate::telemetry::jobs::tests::assert_jobs_capture(&source);
    let request = |dataset| CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(dataset),
        budget: Default::default(),
    };
    source.matches_request(&request(SnapshotDataset::Jobs)).unwrap();
    assert!(source.matches_request(&request(SnapshotDataset::Settings)).is_err());
}
