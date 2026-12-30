use super::*;
use crate::authority::fixture::{FORK, GUID, LOCAL, local, point};
use culprit_model::{DatabaseIdentity, EngineId, SourceContinuity};
use culprit_protocol::{CollectionDescriptionFields, Sample};

pub(crate) fn metadata(edition: u32) -> MssqlAgentJobsMetadata {
    let unavailable = matches!(edition, 4 | 5);
    MssqlAgentJobsMetadata {
        engine_edition: edition,
        major_version: 16,
        availability: if unavailable {
            MssqlAgentAvailability::NotApplicable
        } else {
            MssqlAgentAvailability::Supported
        },
        visibility: if unavailable { MssqlAgentVisibility::Unknown } else { MssqlAgentVisibility::Sysadmin },
        recheck: if unavailable { MssqlAgentMetadataRecheck::NotRead } else { MssqlAgentMetadataRecheck::Unchanged },
        capabilities: [
            MssqlAgentObject::Jobs,
            MssqlAgentObject::Steps,
            MssqlAgentObject::History,
            MssqlAgentObject::Activity,
            MssqlAgentObject::Sessions,
            MssqlAgentObject::Services,
        ]
        .into_iter()
        .map(|object| MssqlAgentCapability {
            object,
            access: if unavailable { MssqlAgentAccess::NotApplicable } else { MssqlAgentAccess::Available },
            columns_sha256: (!unavailable).then(|| "a".repeat(64)),
            object_id: (!unavailable).then(|| "7".into()),
        })
        .collect(),
        history_limit: 64,
    }
}

fn instance() -> (NativeReadContext, AgentScope) {
    let (mut owner, _) = local();
    let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch) } = &owner.partition else {
        unreachable!()
    };
    let authority = AgentAuthority::Instance { member: member.clone(), epoch: Digest::parse(epoch).unwrap() };
    owner.target = CollectionTarget::Shared(member.clone());
    owner.database_writable = None;
    // Managed Instance shares the native instance-backed Agent sources.
    (owner, AgentScope { authority, metadata: metadata(8) })
}

#[test]
fn version_admission_retained_agent_partitions_match_the_declared_instance_profile() {
    let (owner, _) = instance();
    for (edition, allowed) in
        [(0, false), (2, true), (3, true), (4, true), (5, false), (6, false), (8, true), (11, false), (73, false)]
    {
        let metadata = metadata(edition);
        assert_eq!(metadata.matches_partition(&owner.target, &owner.partition), allowed, "{edition}");
    }
    let invalid = MssqlAgentJobsMetadata { major_version: 0, ..metadata(8) };
    assert!(!invalid.matches_partition(&owner.target, &owner.partition));
}

fn job() -> AgentRow {
    AgentRow::Job(MssqlAgentJob {
        observed_at: point(2),
        job_id: GUID.into(),
        name: "nightly".into(),
        enabled: true,
        start_step_id: "1".into(),
        version_number: "1".into(),
        created_without_offset: None,
        modified_without_offset: None,
        activity: Some(MssqlAgentJobActivity {
            agent_session_id: "3".into(),
            requested_without_offset: None,
            request_source: None,
            queued_without_offset: None,
            started_without_offset: None,
            stopped_without_offset: None,
            last_executed_step_id: None,
            last_executed_step_without_offset: None,
            next_scheduled_without_offset: None,
        }),
    })
}

fn capture(context: &NativeReadContext, scope: AgentScope) -> CapturedRead<AgentJobs> {
    let rows = [
        (JOBS, job()),
        (
            STEPS,
            AgentRow::Step(MssqlAgentStep {
                observed_at: point(2),
                job_id: GUID.into(),
                step_id: "1".into(),
                name: "step".into(),
                subsystem: "TSQL".into(),
                database_name: None,
            }),
        ),
        (
            HISTORY,
            AgentRow::History(MssqlAgentHistory {
                observed_at: point(2),
                job_id: GUID.into(),
                instance_id: "41".into(),
                record_before: None,
                step_id: "0".into(),
                stored_step_name: None,
                run_status: 0,
                run_date: "0".into(),
                run_time: "0".into(),
                run_duration: "0".into(),
                sql_message_id: "0".into(),
                sql_severity: "0".into(),
                retries_attempted: "0".into(),
                reported_server: None,
            }),
        ),
        (
            CONTEXT,
            AgentRow::Context(MssqlAgentContext {
                observed_at: point(2),
                bound: MssqlAgentContextBound::Before,
                session: Some(MssqlAgentSession { session_id: "3".into(), started_without_offset: Some(LOCAL.into()) }),
                services: vec![],
                services_limited: false,
            }),
        ),
    ]
    .into_iter()
    .map(|(source, row)| Sample {
        source: culprit_model::SourceId::parse(source).unwrap(),
        key: "first".into(),
        observed_at: point(2),
        row,
    })
    .collect();
    CapturedRead::<AgentJobs> {
        description: CollectionDescriptionFields {
            source: culprit_model::SourceId::parse(JOBS).unwrap(),
            target: context.target.clone(),
            partition: context.partition.clone(),
            observation: ObservationFrame::Snapshot {
                observed_from: point(0),
                observed_until: point(5),
                records: 4,
                sources: SOURCES
                    .map(|source| StateSourceCoverage::observed(source.into(), 1, source == JOBS || source == STEPS))
                    .into(),
            },
            continuity: SourceContinuity::Unverified,
            scope,
        },
        rows,
        read_complete: true,
    }
}

#[test]
fn four_sources_supply_distinct_typed_rows_and_the_portable_summary() {
    let (context, scope) = instance();
    assert!(AgentWitness::bind(context.clone(), scope.clone(), ReadRoute::Scan, None).is_err());
    let CollectionTarget::Shared(resource) = &context.target else { unreachable!() };
    let selected = CollectionSubject::Shared { resource: resource.clone() };
    let witness = AgentWitness::bind(context.clone(), scope.clone(), ReadRoute::Selected, Some(&selected)).unwrap();
    let read = capture(&context, scope.clone());
    let rows = witness.rows(&read).unwrap();
    assert_eq!((rows.jobs.len(), rows.steps.len(), rows.history.len(), rows.context.len()), (1, 1, 1, 1));
    assert_eq!(rows.summaries()[0].last_reported_status, Some(0));
    assert_eq!(rows.history[0].run_date, "0");
    assert!(AgentWitness::bind(context.clone(), scope.clone(), ReadRoute::OptInScan, None).is_ok());
    assert!(AgentWitness::bind(context, scope, ReadRoute::Selected, Some(&CollectionSubject::Database)).is_err());
}

#[test]
fn duplicate_native_key_foreign_owner_and_foreign_session_cannot_contribute_rows() {
    let (context, scope) = instance();
    let witness = AgentWitness::bind(context.clone(), scope.clone(), ReadRoute::OptInScan, None).unwrap();
    let read = capture(&context, scope);
    let mut wrong_source = read.clone();
    wrong_source.rows.swap(0, 1);
    wrong_source.rows[0].row = job();
    assert!(witness.rows(&wrong_source).is_err());

    let mut duplicates = read.clone();
    let mut duplicate = duplicates.rows[0].clone();
    duplicate.key = "different key".into();
    duplicates.rows.push(duplicate);
    let ObservationFrame::Snapshot { records, sources, .. } = &mut duplicates.description.observation else {
        unreachable!()
    };
    *records += 1;
    sources[0].records += 1;
    assert!(witness.rows(&duplicates).is_err());

    let mut stale_agent = read.clone();
    let AgentRow::Job(job) = &mut stale_agent.rows[0].row else { unreachable!() };
    job.activity.as_mut().unwrap().agent_session_id = "4".into();
    assert!(witness.rows(&stale_agent).is_err());

    let mut wrong_owner = read;
    let CollectionTarget::Shared(member) = &mut wrong_owner.description.target else { unreachable!() };
    member.engine = EngineId::from_static("test-engine");
    assert!(witness.rows(&wrong_owner).is_err());
}

#[test]
fn archived_agent_rows_share_live_clock_and_source_coverage_guards() {
    let (context, scope) = instance();
    let witness = AgentWitness::bind(context.clone(), scope.clone(), ReadRoute::OptInScan, None).unwrap();
    let read = capture(&context, scope);

    let mut partial = read.clone();
    partial.rows.pop();
    assert!(witness.rows(&partial).is_err());
    partial.read_complete = false;
    let retained = witness.rows(&partial).unwrap();
    assert_eq!(retained.sources.len(), SOURCES.len());
    assert_eq!(retained.jobs.len(), 1);
    assert!(retained.context.is_empty());

    let mut overcount = read.clone();
    let ObservationFrame::Snapshot { sources, .. } = &mut overcount.description.observation else { unreachable!() };
    sources[0].records += 1;
    assert!(witness.rows(&overcount).is_err());

    let mut foreign_clock = read;
    let sample = &mut foreign_clock.rows[0];
    let AgentRow::Job(job) = &mut sample.row else { unreachable!() };
    job.observed_at = point(8);
    sample.observed_at = job.observed_at.clone();
    assert!(witness.rows(&foreign_clock).is_err());
}

#[test]
fn same_member_with_another_epoch_or_azure_incarnation_is_refused() {
    let (context, scope) = instance();
    let witness = AgentWitness::bind(context.clone(), scope.clone(), ReadRoute::OptInScan, None).unwrap();
    let mut after = NativeReadContext { observed_until: point(8).to_string(), ..context };
    witness.recheck(&after, &scope.authority, scope.metadata.version().unwrap(), &point(6)).unwrap();
    let changed_version = SqlServerVersion::from_native(8, 17).unwrap();
    assert!(witness.recheck(&after, &scope.authority, changed_version, &point(6)).is_err());
    let SourcePartition::InstanceLocal { epoch, .. } = &mut after.partition else { unreachable!() };
    *epoch = Some("b".repeat(64));
    assert!(witness.recheck(&after, &scope.authority, scope.metadata.version().unwrap(), &point(6)).is_err());

    let azure = AzureDatabaseAuthority { logical_guid: GUID.into(), physical_guid: FORK.into() };
    let mut database = DatabaseIdentity::server(ID, "shop", "example.invalid", 1433, None);
    database.incarnation = Some(GUID.into());
    let context = NativeReadContext {
        target: CollectionTarget::Database(database),
        partition: SourcePartition::Target,
        observed_from: point(0).to_string(),
        observed_until: point(5).to_string(),
        database_writable: None,
    };
    let scope =
        AgentScope { authority: AgentAuthority::AzureDatabase { database: azure.clone() }, metadata: metadata(5) };
    let witness =
        AgentWitness::bind(context.clone(), scope.clone(), ReadRoute::Selected, Some(&CollectionSubject::Database))
            .unwrap();
    let read = CapturedRead::<AgentJobs> {
        description: CollectionDescriptionFields {
            source: culprit_model::SourceId::parse(JOBS).unwrap(),
            target: context.target.clone(),
            partition: SourcePartition::Target,
            observation: ObservationFrame::Snapshot {
                observed_from: point(0),
                observed_until: point(5),
                records: 0,
                sources: SOURCES.map(|source| StateSourceCoverage::not_applicable(source.into())).into(),
            },
            scope: scope.clone(),
            continuity: SourceContinuity::Unverified,
        },
        rows: vec![],
        read_complete: true,
    };
    let result = witness.rows(&read).unwrap();
    assert!(result.summaries().is_empty());
    assert!(result.sources.iter().all(|source| source.state == culprit_model::SourceState::NotApplicable));
    let after = NativeReadContext { observed_until: point(9).to_string(), ..context };
    let moved =
        AgentAuthority::AzureDatabase { database: AzureDatabaseAuthority { physical_guid: GUID.into(), ..azure } };
    assert!(witness.recheck(&after, &moved, scope.metadata.version().unwrap(), &point(8)).is_err());
}

#[test]
fn a_read_of_another_source_target_or_time_supplies_no_rows() {
    let (context, scope) = instance();
    let witness = AgentWitness::bind(context.clone(), scope.clone(), ReadRoute::OptInScan, None).unwrap();
    let read = capture(&context, scope);
    assert!(witness.rows(&read).is_ok());

    let mut other_source = read.clone();
    other_source.description.source = culprit_model::SourceId::parse(STEPS).unwrap();
    let mut other_target = read.clone();
    let CollectionTarget::Shared(member) = &mut other_target.description.target else { unreachable!() };
    member.native = culprit_model::NativeIdentity::new("another-instance");
    let mut other_epoch = read.clone();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut other_epoch.description.partition else { unreachable!() };
    *epoch = Some("b".repeat(64));
    let mut later_start = read.clone();
    let ObservationFrame::Snapshot { observed_from, .. } = &mut later_start.description.observation else {
        unreachable!()
    };
    *observed_from = point(1);
    let mut earlier_end = read;
    let ObservationFrame::Snapshot { observed_until, .. } = &mut earlier_end.description.observation else {
        unreachable!()
    };
    *observed_until = point(4);
    for other in [other_source, other_target, other_epoch, later_start, earlier_end] {
        assert!(witness.rows(&other).is_err(), "{:?}", other.description);
    }
}
