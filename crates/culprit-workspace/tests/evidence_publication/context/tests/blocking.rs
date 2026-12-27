use super::*;
use culprit_core::facts::EngineFact;
use culprit_mysql_knowledge::source_question::MysqlQuestion;

#[tokio::test]
async fn focused_native_activity_publishes_its_boundary_and_opaque_parent_key_without_copying_original_context() {
    for (source, records) in crate::capture_fixtures::blocking::blocking_evidence_cases() {
        let catalog = PhysicalCatalog::<culprit_evidence::analytical::test_support::JsonProjection>::new().unwrap();
        let recovery = crate::capture_fixtures::Recovery::capture(
            "fixture:test",
            catalog.digest(),
            source.clone(),
            records,
            240_020,
        );
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        let published = culprit_evidence::analytical::publication::input(&catalog, &range).unwrap();
        let public = published_observation(&published);
        let Some((snapshot, result)) = source.observation.focused_blocking_result() else { unreachable!() };
        assert_eq!(public["kind"], "focused-blocking-context");
        assert_eq!(public["data"]["focus_key"], result.focus.key().unwrap());
        assert_eq!(public["data"]["snapshot"], serde_json::to_value(snapshot).unwrap());
        for (key, value) in [
            ("binding", serde_json::to_value(result.binding).unwrap()),
            ("membership", serde_json::to_value(result.membership).unwrap()),
            ("request_end", serde_json::to_value(result.request_end).unwrap()),
            ("closure", serde_json::to_value(&result.closure).unwrap()),
        ] {
            assert_eq!(public["data"][key], value, "{key}");
        }
        assert_eq!(authenticated_focus_key(&range), result.focus.key().unwrap());
        assert_eq!(published.get("RangeKind").unwrap(), "focused");
        assert!(serde_json::from_value::<SourceObservation>(public.clone()).is_err());
        for private in ["focus", "original", "target", "partition", "statement", "parent"] {
            assert!(public["data"].get(private).is_none(), "{private}");
        }
        let encoded = serde_json::to_string(&published).unwrap();
        for private in [
            "private-blocking-native-member",
            "private-blocking-native-lineage",
            "SELECT id",
            "VACUUM orders",
            "fixture.invalid",
        ] {
            assert!(!encoded.contains(private), "{private}");
        }
    }
}

#[tokio::test]
async fn selected_ticket_context_projects_only_opaque_focus_execution_and_bounded_cohort_metadata() {
    let (source, records) = crate::capture_fixtures::mysql_metadata_context::metadata_lock_context_evidence(
        crate::capture_fixtures::mysql_metadata_context::MetadataLockContextCase::Mysql,
    );
    let catalog = PhysicalCatalog::<culprit_evidence::analytical::test_support::JsonProjection>::new().unwrap();
    let recovery = crate::capture_fixtures::Recovery::capture(
        "fixture:metadata-context",
        catalog.digest(),
        source.clone(),
        records,
        982_921,
    );
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let published = culprit_evidence::analytical::publication::input(&catalog, &range).unwrap();
    let Some((_, header, EngineFact::Mysql(own))) = source.asked_sessions() else { panic!() };
    let result = own.metadata_lock_context().unwrap();
    let public = published_observation(&published);
    assert_eq!(public["kind"], "metadata-lock-context");
    assert_eq!(public["data"]["focus_key"], header.focus_key);
    assert_eq!(public["data"]["cohort_rows"], 3);
    assert_eq!(
        public["data"]["execution_key"],
        SourceReadExecutionScope::from_context(
            SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext),
            &header.execution
        )
        .unwrap()
        .key()
        .unwrap()
    );
    assert_eq!(result.cohort.len(), 3);
    assert!(serde_json::from_value::<SourceObservation>(public.clone()).is_err());
    for key in ["execution", "result", "cohort", "original", "statement", "parent", "tickets"] {
        assert!(public["data"].get(key).is_none(), "{key}");
    }
    let serialized = serde_json::to_string(&published).unwrap();
    assert!(!serialized.contains("mdl-private-canary"));
    assert!(!serialized.contains("native-login-701"));
}

#[test]
fn ticket_publication_rejects_a_private_focus_in_place_of_the_opaque_key() {
    let (mut source, _) = crate::capture_fixtures::mysql_metadata_context::metadata_lock_context_evidence(
        crate::capture_fixtures::mysql_metadata_context::MetadataLockContextCase::Mysql,
    );
    let SourceObservation::Activity { header: Some(ActivityCaptureHeader::SourceRead(header)), .. } =
        &mut source.observation
    else {
        panic!()
    };
    header.focus_key = "private-ticket-focus".into();
    assert!(observation(&source).is_err());
}

#[test]
fn ticket_publication_rejects_an_execution_owned_by_a_different_engine() {
    use culprit_protocol::{CollectionTarget, SourcePartition};

    let (mut source, _) = crate::capture_fixtures::mysql_metadata_context::metadata_lock_context_evidence(
        crate::capture_fixtures::mysql_metadata_context::MetadataLockContextCase::Mysql,
    );
    let SourceObservation::Activity { header: Some(ActivityCaptureHeader::SourceRead(header)), .. } =
        &mut source.observation
    else {
        panic!()
    };
    let CollectionTarget::Database(target) = &mut header.execution.target else { panic!() };
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut header.execution.partition else { panic!() };
    target.engine = culprit_portable_roster::engine_ids::POSTGRES;
    member.engine = target.engine.clone();
    assert!(culprit_protocol::LocalResourceReadScope::from_context(&header.execution).is_ok());
    assert!(source.observation.source_read_question().is_none());
    assert!(observation(&source).is_err());
}
