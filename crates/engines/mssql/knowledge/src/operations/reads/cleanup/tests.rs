use super::{Capture, require_cleanup_owner};
use crate::activity::reads::held::database_context::fixture::{epoch_fields, row};
use crate::activity::reads::held::fixture::replace;
use crate::instance::fixture::{azure_metadata, epoch, metadata};
use crate::local_source::Context;
use crate::row::Val;
use crate::session::FrozenDeclaration;
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::ErrorCode;

#[tokio::test]
async fn cleanup_on_a_server_that_refuses_its_start_time_lacks_a_right() {
    let refused = Err(refusal(ErrorCode::PermissionDenied, 300));
    for (started, expected) in [(Ok(vec![epoch(100)]), None), (refused, Some(ErrorCode::PermissionDenied))] {
        let mut reader = FakeRead::new(vec![Ok(vec![metadata()]), started, Ok(vec![row(3)])]);
        let context = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
        assert_eq!(require_cleanup_owner(&context).err().map(|error| error.code), expected);
    }
}

/// On a customer's server nothing but this name tells where a saved read was refused.
#[test]
fn a_saved_read_with_a_source_that_nobody_declared_names_the_rule_that_refused_it() {
    use super::{CleanupFamily, RetainedCleanup};
    use culprit_model::{
        DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
    };
    use culprit_protocol::{CollectionTarget, DatasetFields, SourcePartition, StateSnapshotDescription};
    let member = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("machine"),
        native: NativeIdentity::new("member"),
    };
    let partition = SourcePartition::InstanceLocal { member: Some(member), epoch: Some("start".into()) };
    let target: CollectionTarget = DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None).into();
    for (source, refused_by) in
        [(CleanupFamily::Horizon.source().name, None), ("another", Some("mssql.cleanup.source"))]
    {
        let snapshot = StateSnapshotDescription::<DatasetFields<()>> {
            dataset: DatasetFields::Cleanup,
            observed_from: "2026-01-01T12:00:00Z".into(),
            observed_until: "2026-01-01T12:00:01Z".into(),
            records: 0,
            sources: vec![StateSourceCoverage::collected(source.into(), 0)],
        };
        let read = RetainedCleanup::from_snapshot(&target, &partition, &snapshot, []);
        let error = read.err();
        let refused = error.as_ref().and_then(|error| error.diagnostic()?.locator_in_test());
        assert_eq!(refused, refused_by);
    }
}

/// Azure SQL Database doesn't tell every login which process answers. The reader saves such a read, so the analysis may
/// not refuse it, and nobody else may leave the instance out.
#[tokio::test]
async fn a_saved_read_of_a_database_in_azure_counts_without_its_process() {
    use super::{CleanupFamily, RetainedCleanup};
    use culprit_model::{MeasurementScope, StateSourceCoverage};
    use culprit_protocol::{CollectionTarget, DatasetFields, SourcePartition, StateSnapshotDescription};

    let unnamed = replace(&row(5), &[("replica_id", Val::Null)]);
    let mut reader = FakeRead::new(vec![Ok(vec![azure_metadata()]), Ok(vec![unnamed])]);
    let context = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    require_cleanup_owner(&context).unwrap();
    let saved = context.database_read("2020-01-01T06:00:01Z").unwrap();
    assert_eq!(saved.partition, SourcePartition::Target);

    let snapshot = StateSnapshotDescription::<DatasetFields<()>> {
        dataset: DatasetFields::Cleanup,
        observed_from: saved.observed_from.clone(),
        observed_until: saved.observed_until.clone(),
        records: 0,
        sources: vec![StateSourceCoverage::collected(CleanupFamily::Horizon.source().name.into(), 0)],
    };
    let admitted_from = |target: &CollectionTarget, partition: &SourcePartition| {
        RetainedCleanup::from_snapshot(target, partition, &snapshot, []).is_ok()
    };
    let admitted = |target: &CollectionTarget| admitted_from(target, &saved.partition);
    assert!(admitted(&saved.target));
    let mut own_server = saved.target.database().unwrap().clone();
    own_server.incarnation = None;
    assert!(!admitted(&own_server.into()), "a server of one's own always names its instance");
    let incident = crate::dataset::IncidentFamily::Cleanup.qualify(&saved.target, &saved.partition);
    assert_ne!(incident, Ok(MeasurementScope::Database), "no incident follows a session of an unknown process");

    let copy = replace(&row(5), &epoch_fields(false));
    let copy = replace(&copy, &[("updateability", Val::Text("READ_ONLY".into()))]);
    let mut reader = FakeRead::new(vec![Ok(vec![azure_metadata()]), Ok(vec![copy])]);
    let context = Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap();
    let SourcePartition::InstanceLocal { member: Some(member), epoch: None } =
        context.database_read("2020-01-01T06:00:01Z").unwrap().partition
    else {
        panic!("a copy says which one it is, but this one hides since when it runs")
    };
    assert!(admitted_from(&saved.target, &SourcePartition::InstanceLocal { member: Some(member), epoch: None }));
    let nameless = SourcePartition::InstanceLocal { member: None, epoch: Some("start".into()) };
    assert!(!admitted_from(&saved.target, &nameless), "nobody knows which copy this is");
}

/// Without the right to see when its server started, a primary keeps its name and its place over a failover.
#[tokio::test]
async fn a_read_ends_on_the_server_where_it_started() {
    let on = |physical: &str| {
        let hidden = replace(&row(5), &epoch_fields(false));
        replace(&hidden, &[("physical_incarnation", Val::Text(physical.into()))])
    };
    for (last, is_same) in [("physical-before", true), ("physical-after", false)] {
        let answers = vec![Ok(vec![azure_metadata()]), Ok(vec![on("physical-before")]), Ok(vec![on(last)])];
        let mut io = FakeRead::new(answers).with_generation(1);
        let before = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
        let observed = Some((before.clone(), before.activity.at.clone()));
        let capture = Capture { host: "fixture.invalid".into(), port: 1433, max_rows: 10, profile: None, observed };
        assert_eq!(capture.verify(&mut io).await.unwrap(), is_same, "{last}");
    }
}
