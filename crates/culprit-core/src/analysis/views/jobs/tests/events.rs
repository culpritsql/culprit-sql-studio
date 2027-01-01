use super::{JobsReport, explain};
use culprit_model::coverage::StateSourceCoverage;
use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_model::{SourceState, reports::jobs::JobEntryKind, t};
use culprit_mysql_knowledge::jobs::MysqlEventSchedulerSetting;
use culprit_mysql_knowledge::jobs::MysqlEventsMetadata;
use culprit_mysql_knowledge::jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE;
use culprit_mysql_knowledge::jobs::{MysqlEventCatalogLayout, MysqlEventStatus, MysqlEventType, MysqlScheduledEvent};
use culprit_protocol::declared_reads::ReadRow;
use culprit_protocol::{NativeReadContext, SourcePartition};
type MysqlEventsSnapshot = culprit_mysql_knowledge::jobs::MysqlEventsSnapshot<crate::Observation>;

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
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
            culprit_mysql_knowledge::facts::MysqlFact::MysqlScheduledEvent(Box::new(point)),
        )),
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

fn report(snapshot: MysqlEventsSnapshot) -> JobsReport {
    explain(
        &crate::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::ScheduledEvents {
            snapshot: Box::new(snapshot),
            read_complete: true,
        }),
        crate::analysis::test_access(&culprit_portable_roster::engine_ids::MYSQL),
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap()
}

#[test]
fn disabled_event_and_off_configuration_explain_only_recorded_definition_and_last_start_limits() {
    let read = read();
    let report = report(read);
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].kind, JobEntryKind::State);
    assert_eq!(report.title.source(), Some(&culprit_model::message!("view.mysql_events.title")));
    assert!(report.limitations.iter().all(|line| line.source().is_some()));
    assert_eq!(
        report.summary.source(),
        Some(&culprit_model::message!(
            "view.mysql_events.summary",
            setting = "OFF",
            at = culprit_model::i18n::MessageValue::Timestamp("2026-11-20T12:00:00Z".into()),
            zone = "+00:00"
        ))
    );
    assert!(report.entries[0].row.job_id.is_none());
    assert!(report.entries[0].row.entry.explanation.text().contains(&t!("view.mysql_events.event.disabled")));
    assert!(report.limitations.iter().any(|line| line == &t!("view.mysql_events.limit.outcome")));
    assert!(report.limitations.iter().any(|line| line == &t!("view.mysql_events.limit.setting")));
    let last = report.entries[0]
        .row
        .metrics
        .iter()
        .find(|metric| metric.key == "view.mysql_events.field.last_started")
        .unwrap();
    assert_eq!(last.text.as_deref(), Some(t!("view.mysql_events.unknown").as_str()));
}
#[test]
fn partial_visibility_and_missing_original_body_never_become_empty_success() {
    let mut read = read();
    read.metadata.database_event_visibility = false;
    read.sources[0].complete_scope = false;
    read.sources[0].state = SourceState::Partial;
    let partial = report(read.clone());
    assert!(partial.limitations.iter().any(|line| line == &t!("view.mysql_events.limit.visibility")));
    assert_eq!(partial.sources[0].state, SourceState::Partial);
    read.observations.clear();
    let missing = explain(
        &crate::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::ScheduledEvents {
            snapshot: Box::new(read),
            read_complete: false,
        }),
        crate::analysis::test_access(&culprit_portable_roster::engine_ids::MYSQL),
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap();
    assert_eq!(missing.native_rows, 1);
    assert_eq!(missing.observed_rows, 0);
    assert!(!missing.read_complete);
    assert!(missing.limitations.iter().any(|line| line == &t!("view.jobs.limit.read")));
}
#[test]
fn permission_unsupported_and_known_empty_share_no_generic_failure_or_health_verdict() {
    for layout in [
        MysqlEventCatalogLayout::Available,
        MysqlEventCatalogLayout::Unsupported,
        MysqlEventCatalogLayout::PermissionDenied,
    ] {
        let mut read = read();
        read.observations.clear();
        read.metadata.layout = layout;
        read.sources[0] = if layout == MysqlEventCatalogLayout::Available {
            StateSourceCoverage::collected(MYSQL_SCHEDULED_EVENTS_SOURCE.into(), 0)
        } else {
            StateSourceCoverage::unavailable(
                MYSQL_SCHEDULED_EVENTS_SOURCE.into(),
                if layout == MysqlEventCatalogLayout::PermissionDenied {
                    culprit_model::error::ErrorCode::PermissionDenied
                } else {
                    culprit_model::error::ErrorCode::Unsupported
                },
                None,
            )
        };
        let report = report(read);
        assert!(report.entries.is_empty());
        assert!(report.summary.contains("OFF"));
        assert!(report.limitations.iter().any(|line| line == &t!("view.mysql_events.limit.outcome")));
    }
}
#[test]
fn current_configured_on_and_replica_disabled_or_unknown_state_never_claim_an_executing_worker() {
    for status in [
        None,
        Some(MysqlEventStatus::Unknown),
        Some(MysqlEventStatus::ReplicaSideDisabled),
        Some(MysqlEventStatus::SlavesideDisabled),
    ] {
        let mut read = read();
        read.metadata.scheduler_setting = Some(MysqlEventSchedulerSetting::On);
        read.sources[0].complete_scope = false;
        read.sources[0].state = SourceState::Partial;
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
            culprit_mysql_knowledge::facts::MysqlFact::MysqlScheduledEvent(event),
        )) = &mut read.observations[0].body
        else {
            unreachable!()
        };
        event.status = status;
        let report = report(read);
        assert!(report.summary.contains("ON"));
        assert_eq!(report.entries[0].kind, JobEntryKind::State);
        assert!(report.limitations.iter().any(|line| line == &t!("view.mysql_events.limit.setting")));
    }
}

#[test]
fn shared_section_preserves_the_native_wording_and_source_without_inventing_a_run() {
    let read = read();
    let target = read.context.target.database().unwrap().clone();
    let key = read.observations[0].key.clone();
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
    snapshot.server.database = target.database.clone();
    snapshot.bind_identity(target);
    snapshot
        .set_jobs_fact(Some(crate::facts::EngineFact::Mysql(
            culprit_mysql_knowledge::facts::MysqlFact::ScheduledEvents {
                snapshot: Box::new(read),
                read_complete: true,
            },
        )))
        .unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    let report = crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
    let native = &report.sections.job_history().unwrap().entries[0].row;
    let section = report.sections.jobs().unwrap();
    let [published] = section.rows.as_slice() else { panic!("expected the observed scheduled event") };
    assert_eq!(published.entry, native.entry);
    assert_eq!(published.entry.title.source(), Some(&culprit_model::message!("view.mysql_events.event.title")));
    assert_eq!(
        published.entry.investigation[0].source(),
        Some(&culprit_model::message!("view.mysql_events.investigate"))
    );
    assert_eq!(published.source.as_str(), MYSQL_SCHEDULED_EVENTS_SOURCE);
    assert_eq!(published.observation_key, key);
    assert_eq!((published.state, published.occurred_at.as_ref()), (None, None));
    let name = published.metrics.iter().find(|metric| metric.is("view.mysql_events.field.name")).unwrap();
    assert_eq!(name.text.as_deref(), Some("nightly"));
    assert!(published.metrics.iter().all(|metric| !metric.is("view.jobs.metric.owner")));
}

#[test]
fn mysql_job_projection_requires_the_source_owner() {
    let source = read();
    let access = crate::analysis::test_access(&culprit_portable_roster::engine_ids::POSTGRES);
    let error = access.require_owner(source.context.target.engine()).unwrap_err();
    let fact = crate::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::ScheduledEvents {
        snapshot: Box::new(source),
        read_complete: true,
    });
    let refused = explain(&fact, access, &culprit_portable_roster::builtin_roster());
    assert_eq!(refused.unwrap_err().message, error.message);
}

fn captured_events(read: &MysqlEventsSnapshot) -> crate::telemetry::CollectionDescription {
    use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription};
    use culprit_mysql_knowledge::facts::MysqlFact;
    CollectionDescription {
        target: read.context.target.clone(),
        partition: read.context.partition.clone(),
        source: MYSQL_SCHEDULED_EVENTS_SOURCE.into(),
        continuity: culprit_model::SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Jobs,
                observed_from: read.context.observed_from.clone(),
                observed_until: read.context.observed_until.clone(),
                records: read.observations.len() as u32,
                sources: read.sources.clone(),
            },
            MysqlFact::MysqlEventsScope { metadata: Box::new(read.metadata.clone()) },
        ),
    }
}

#[test]
fn restored_events_keep_their_instance_and_writability_when_the_job_rows_are_reopened() {
    use crate::facts::EngineFact;
    use crate::telemetry::{CollectionRequest, CollectionSelection, SnapshotDataset};
    use culprit_mysql_knowledge::facts::MysqlFact;

    let mut read = read();
    read.metadata.database_writable = false;
    read.context.database_writable = Some(false);
    let source = captured_events(&read);
    let request = CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::Snapshot { dataset: SnapshotDataset::Jobs, input: None },
        budget: Default::default(),
    };
    source.matches_request(&request).unwrap();
    assert!(source.partition_is_consistent());
    assert!(source.observation.covers_request());
    let restored = EngineFact::jobs_from_source(&source, read.observations.clone(), true).unwrap();
    assert_eq!(restored.jobs_context(), Some(&read.context));
    assert_eq!(
        restored,
        EngineFact::Mysql(MysqlFact::ScheduledEvents { snapshot: Box::new(read.clone()), read_complete: true })
    );

    let mut unqualified = source;
    unqualified.partition = SourcePartition::Target;
    assert!(!unqualified.partition_is_consistent());
    assert!(unqualified.matches_request(&request).is_err());
    assert!(EngineFact::jobs_from_source(&unqualified, read.observations, true).is_err());
}

#[test]
fn an_event_scope_identifies_jobs_even_when_the_saved_dataset_is_wrong() {
    use crate::telemetry::{SnapshotDataset, SourceObservation, TelemetryCollection};
    let mut source = captured_events(&read());
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.dataset = SnapshotDataset::Operational;
    assert_eq!(source.observation.collection(), TelemetryCollection::Snapshot(SnapshotDataset::Jobs));
    assert!(!source.observation.covers_request());
}
