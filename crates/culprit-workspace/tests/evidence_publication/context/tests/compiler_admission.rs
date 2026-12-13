use super::*;
use culprit_model::{
    error_detail::DeliveryProblem,
    plan::{DefinitionPayload, digest},
};

#[tokio::test]
async fn compiler_publication_preserves_coverage_and_safe_approval_without_original_scope_or_sql() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut fixture = culprit_workspace::capture_fixtures::investigations::compiler_admission::compiler_admission_investigation_fixture();
    fixture.intent.qualification.measured_mut().unwrap().read_metrics.templates[0].statement =
        DefinitionPayload::sql_with_grammar(
            "SELECT private_compiler_cost_query FROM private_compiler_cost_observer WHERE label='private-cost-label'",
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
        );
    assert!(fixture.intent.is_valid());
    let (source, records) =
        culprit_workspace::capture_fixtures::investigations::compiler_admission::compiler_admission_evidence();
    let catalog = PhysicalCatalog::<culprit_evidence::analytical::test_support::JsonProjection>::new().unwrap();
    let mut recovery = culprit_workspace::capture_fixtures::Recovery::capture(
        "fixture:test",
        catalog.digest(),
        source.clone(),
        records,
        240_001,
    );
    recovery.manifest.investigation = Some(DiagnosticInvestigationLineage::from_intent(&fixture.intent).unwrap());
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let published = culprit_evidence::analytical::publication::input(&catalog, &range).unwrap();
    let public = &published["source"]["observation"];
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::FocusedCompilationAdmissionScope {
                result,
            })),
    } = &source.observation
    else {
        panic!()
    };
    assert_eq!(public["kind"], "focused-compilation-admission-context");
    assert_eq!(public["data"]["snapshot"], serde_json::to_value(snapshot).unwrap());
    assert_eq!(public["data"]["focus_key"], result.focus.key().unwrap());
    assert_eq!(public["data"]["membership"], "observed");
    assert_eq!(public["data"]["source"], "matched");
    assert!(serde_json::from_value::<SourceObservation>(public.clone()).is_err());
    for private in ["focus", "original", "target", "partition", "gateways"] {
        assert!(public["data"].get(private).is_none(), "{private}");
    }
    let control = &published["_culprit"];
    assert_eq!(control["focus_key"], result.focus.key().unwrap());
    assert_eq!(control["range_kind"], "focused");
    let owner = &control["investigation"];
    assert_eq!(owner["intent_key"], fixture.intent.key().unwrap());
    assert_eq!(owner["admission"]["qualification_key"], fixture.intent.qualification.key().unwrap());
    assert_eq!(
        owner["admission"]["cost_evidence"],
        serde_json::to_value(&fixture.intent.qualification.measured().unwrap().evidence).unwrap()
    );
    assert_eq!(owner["budget"], serde_json::to_value(&fixture.intent.budget).unwrap());
    assert_eq!(owner["execution"]["kind"], "database");
    for private in ["scope", "target", "partition", "qualification", "read_metrics"] {
        assert!(owner.get(private).is_none(), "{private}");
    }
    let encoded = serde_json::to_string(&published).unwrap();
    for private in [
        "private-original-memory-native-source",
        "private-memory-native-member",
        "private-memory-native-namespace",
        "private-memory-native-epoch",
        "private-memory-client",
        "private-memory-login",
        "private-memory-host",
        "private_memory_original",
        "private_compiler_cost",
    ] {
        assert!(!encoded.contains(private), "{private}");
    }
}

#[tokio::test]
async fn another_valid_compiler_question_cannot_reuse_the_sealed_investigation_owner() {
    let fixture = culprit_workspace::capture_fixtures::investigations::compiler_admission::compiler_admission_investigation_fixture();
    let (source, records) =
        culprit_workspace::capture_fixtures::investigations::compiler_admission::compiler_admission_evidence();
    let catalog = PhysicalCatalog::<culprit_evidence::analytical::test_support::JsonProjection>::new().unwrap();
    let mut recovery = culprit_workspace::capture_fixtures::Recovery::capture(
        "fixture:test",
        catalog.digest(),
        source,
        records,
        240_001,
    );
    recovery.manifest.investigation = Some(DiagnosticInvestigationLineage::from_intent(&fixture.intent).unwrap());
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::FocusedCompilationAdmissionScope {
                result,
                ..
            })),
        ..
    } = &mut recovery.manifest.source.observation
    else {
        panic!()
    };
    result.focus.parent.payload_sha256 = digest(b"another valid compiler admission parent payload");
    assert!(result.is_valid());
    let error = reopen(&recovery, &recovery.manifest.range_id).await.err().unwrap();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}
