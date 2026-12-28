use super::*;
use crate::capture_fixtures::mssql_test_ext::CollectionDescriptionMssqlTestExt;
use culprit_protocol::DiagnosticCaptureRef;

#[test]
fn page_population_context_retains_its_role_and_only_an_opaque_original_activity_association() {
    let fixture = crate::capture_fixtures::page_task_holders::page_task_holder_fixture(
        crate::capture_fixtures::page_task_holders::PageTaskHolderCase::QualifiedBoth,
    );
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::PageTaskHoldersScope {
                focus,
                ..
            })),
        ..
    } = &fixture.source.observation
    else {
        panic!()
    };
    let parent = focus.participant.parent.capture_ref();
    let mut source = fixture.page_source;
    for original in [None, Some(parent.clone())] {
        let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::PageWaitTargetsScope {
                    original_activity,
                    ..
                })),
            ..
        } = &mut source.observation
        else {
            panic!()
        };
        *original_activity = original.clone();
        let public = observation(&source).unwrap();
        assert_eq!(public["kind"], "page-wait-targets-context");
        assert_eq!(public["data"]["database_writable"], true);
        assert_eq!(
            public["data"]["original_activity_key"],
            serde_json::to_value(original.as_ref().map(DiagnosticCaptureRef::key).transpose().unwrap()).unwrap()
        );
        assert!(public["data"].get("original_activity").is_none());
        let encoded = serde_json::to_string(&public).unwrap();
        assert!(!encoded.contains(&parent.capture.observation_id));
        assert!(!encoded.contains("manifest_sha256"));
        assert!(serde_json::from_value::<SourceObservation>(public).is_err());
    }
}

#[test]
fn page_followup_coverage_exposes_only_the_snapshot_focus_key_and_observed_role() {
    use crate::capture_fixtures::{
        page_task_holders::{PageTaskHolderCase, page_task_holder_fixture},
        page_writers::{PageWriterCase, page_writer_fixture},
    };

    let holder = page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth).source;
    let writer = page_writer_fixture(PageWriterCase::TargetWriter).source;
    for (source, kind, key) in [
        (&holder, "page-task-holders-context", holder.page_task_holder_focus().unwrap().key().unwrap()),
        (&writer, "page-wait-writers-context", writer.page_wait_writer_focus().unwrap().key().unwrap()),
    ] {
        let expected = serde_json::json!({
            "kind":kind,
            "data":{
                "snapshot":source.observation.snapshot().unwrap(),
                "focus_key":key,
                "database_writable":true,
            },
        });
        assert_eq!(observation(source).unwrap(), expected);
    }
}
