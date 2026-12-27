use super::*;
use culprit_core::telemetry::NativeDataset;
use culprit_model::{coverage::StateSourceCoverage, plan::digest};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{CollectionTarget, SourcePartition};

#[test]
fn source_read_public_context_keeps_only_snapshot_and_opaque_question_execution_keys() {
    let mut source =
        crate::capture_fixtures::investigations::compiler_admission::compiler_admission_investigation_fixture()
            .baseline_source;
    let CollectionTarget::Database(database) = &mut source.target else { panic!() };
    database.incarnation = Some("private-source-read-logical-database".into());
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else { panic!() };
    member.namespace.id = "private-source-read-namespace".into();
    member.native.id = "private-source-read-native-member".into();
    let execution = source.activity_read_context().unwrap();
    let scope = SourceReadExecutionScope::from_context(
        SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
        &execution,
    )
    .unwrap();
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)),
        records: 0,
        observed_from: execution.observed_from.clone(),
        observed_until: execution.observed_until.clone(),
        sources: vec![StateSourceCoverage::observed(
            culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id.into(),
            0,
            false,
        )],
    };
    let focus_key = digest(b"private-original-and-gateway-proof");
    source.observation = SourceObservation::source_read(
        snapshot.clone(),
        SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
        focus_key.clone(),
        Box::new(execution),
    );
    let public = super::super::observation(&source).unwrap();
    assert_eq!(public["kind"], "source-read-context");
    assert_eq!(public["data"]["snapshot"], serde_json::to_value(&snapshot).unwrap());
    assert_eq!(public["data"]["focus_key"], focus_key);
    assert_eq!(public["data"]["execution_key"], scope.key().unwrap());
    assert!(serde_json::from_value::<SourceObservation>(public.clone()).is_err());
    for field in ["execution", "target", "partition", "basis", "prerequisite", "database_writable"] {
        assert!(public["data"].get(field).is_none(), "{field}");
    }
    let encoded = serde_json::to_string(&public).unwrap();
    for canary in
        ["private-source-read-logical-database", "private-source-read-namespace", "private-source-read-native-member"]
    {
        assert!(!encoded.contains(canary), "{canary}");
    }
    let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } =
        &mut source.observation
    else {
        panic!("source-read fixture lost its typed header")
    };
    assert!(header.published_snapshot(&snapshot, "private-execution-proof".into()).is_err());
    header.focus_key = "private-native-focus".into();
    assert!(super::super::observation(&source).is_err());
}
