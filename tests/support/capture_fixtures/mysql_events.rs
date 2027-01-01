//! One native event corpus drives the SDK and both offline stores, without a second decoder.
use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    time::SourceContinuity,
};
use culprit_mysql_knowledge::jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE;
use culprit_mysql_knowledge::jobs::{
    MysqlEventCatalogLayout, MysqlEventSchedulerSetting, MysqlEventStatus, MysqlEventType, MysqlEventsMetadata,
    MysqlScheduledEvent,
};
use culprit_protocol::SourcePartition;
use culprit_protocol::declared_reads::ReadRow;

pub use culprit_core::telemetry::fixture::cases::MysqlEventsCase;

pub fn mysql_events_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    [
        MysqlEventsCase::Disabled,
        MysqlEventsCase::Enabled,
        MysqlEventsCase::ReplicaDisabled,
        MysqlEventsCase::UnknownAndNull,
        MysqlEventsCase::Partial,
        MysqlEventsCase::Unavailable,
        MysqlEventsCase::Empty,
    ]
    .into_iter()
    .map(mysql_events_evidence)
    .collect()
}
pub fn mysql_events_evidence(case: MysqlEventsCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let unknown = matches!(case, MysqlEventsCase::UnknownAndNull);
    let empty = matches!(case, MysqlEventsCase::Unavailable | MysqlEventsCase::Empty);
    let status = match case {
        MysqlEventsCase::Enabled => Some(MysqlEventStatus::Enabled),
        MysqlEventsCase::ReplicaDisabled => Some(MysqlEventStatus::ReplicaSideDisabled),
        MysqlEventsCase::UnknownAndNull => None,
        _ => Some(MysqlEventStatus::Disabled),
    };
    let point = MysqlScheduledEvent {
        observed_at: culprit_model::UtcInstant::parse("2026-11-20T12:00:01Z").unwrap(),
        schema: "shop".into(),
        name: "nightly_event".into(),
        status,
        event_type: (!unknown).then_some(MysqlEventType::Recurring),
        time_zone: (!unknown).then(|| "SYSTEM".into()),
        interval_value: (!unknown).then(|| "1".into()),
        interval_field: (!unknown).then(|| "DAY".into()),
        execute_at_without_offset: None,
        starts_without_offset: Some("2026-11-20T13:00:00".into()),
        ends_without_offset: None,
        last_started_without_offset: matches!(case, MysqlEventsCase::Enabled).then(|| "2026-11-19T13:00:00".into()),
        created_without_offset: Some("2026-11-20T10:00:00".into()),
        altered_without_offset: None,
    };
    let records = if empty {
        vec![]
    } else {
        vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
            MYSQL_SCHEDULED_EVENTS_SOURCE,
            point.key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
                culprit_mysql_knowledge::facts::MysqlFact::MysqlScheduledEvent(Box::new(point)),
            )),
        ))]
    };
    let mut coverage = if matches!(case, MysqlEventsCase::Unavailable) {
        StateSourceCoverage::unavailable(
            MYSQL_SCHEDULED_EVENTS_SOURCE.into(),
            culprit_model::ErrorCode::PermissionDenied,
            None,
        )
    } else {
        StateSourceCoverage::observed(
            MYSQL_SCHEDULED_EVENTS_SOURCE.into(),
            records.len() as u32,
            !unknown && !matches!(case, MysqlEventsCase::Partial),
        )
    };
    if matches!(case, MysqlEventsCase::Partial) {
        coverage.stopped = Some(CollectionStop::RowLimit);
    }
    let member = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MYSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("mysql-server").qualified("server_uuid", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        native: NativeIdentity::new("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
    };
    let source = CollectionDescription {
        target: culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MYSQL,
            "shop",
            "fixture.invalid",
            3306,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(member),
            epoch: Some("original-native-process".into()),
        },
        source: MYSQL_SCHEDULED_EVENTS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Jobs,
                observed_from: "2026-11-20T12:00:00Z".into(),
                observed_until: "2026-11-20T12:00:02Z".into(),
                records: records.len() as u32,
                sources: vec![coverage],
            },
            culprit_mysql_knowledge::facts::MysqlFact::MysqlEventsScope {
                metadata: Box::new(MysqlEventsMetadata {
                    scheduler_setting: Some(if matches!(case, MysqlEventsCase::Enabled) {
                        MysqlEventSchedulerSetting::On
                    } else {
                        MysqlEventSchedulerSetting::Off
                    }),
                    scheduler_observed_at: "2026-11-20T12:00:00Z".into(),
                    database_event_visibility: !unknown,
                    layout: if matches!(case, MysqlEventsCase::Unavailable) {
                        MysqlEventCatalogLayout::PermissionDenied
                    } else {
                        MysqlEventCatalogLayout::Available
                    },
                    session_time_zone: Some("+00:00".into()),
                    database_writable: true,
                }),
            },
        ),
    };
    let rows = records
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { unreachable!() };
            row.clone()
        })
        .collect();
    assert!(culprit_core::facts::EngineFact::jobs_from_source(&source, rows, true).unwrap().is_valid_jobs_read());
    (source, records)
}
