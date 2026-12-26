use super::require_cleanup_owner;
use crate::activity::reads::held::database_context::fixture::row;
use crate::instance::fixture::{epoch, metadata};
use crate::local_source::Context;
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
        let rule = read.err().and_then(|error| error.diagnostic().and_then(|diagnostic| diagnostic.code_rule()));
        assert_eq!(rule.as_ref().map(|rule| rule.as_str()), refused_by);
    }
}
