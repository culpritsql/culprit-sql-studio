use super::{
    CollectionDescription, DiagnosticCheckpointPart, PagedSnapshotDescription, SnapshotDataset, SourceObservation,
    TelemetryRecord,
};
use crate::events::{EventKind, EventSource};
use crate::telemetry::{DIAGNOSTIC_CONTROLLER_VERSION, activity};
use crate::{Actionability, Category, Confidence, Finding, Severity, Subject, SubjectKind};
use crate::{DatabaseIdentity, DerivedChange, DerivedFinding, DerivedGuidance};
use culprit_model::SourceContinuity;
use culprit_protocol::SourcePartition;

#[test]
fn normalization_defenses_require_the_source_for_activity_checkpoint_and_derived_rows() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = CollectionDescription {
        target: DatabaseIdentity::server(crate::engine_ids::POSTGRES, "shop", "fixture.invalid", 5432, None).into(),
        partition: SourcePartition::Target,
        source: "fixture".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::paged(PagedSnapshotDescription {
            dataset: SnapshotDataset::Settings,
            observed_from: "2020-01-01T00:00:00Z".into(),
            sources: vec!["settings".into()],
        }),
    };
    let actor = crate::telemetry::activity::tests::request("42");
    let incident = crate::derived_diagnosis::tests::incident();
    let checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        target: source.target.clone(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        input: incident.revision_reference.capture_ref(),
        part: 0,
        parts: 1,
        episodes: vec![],
    };
    let check = crate::CheckId::parse("fixture").unwrap();
    let finding = DerivedFinding {
        analysis_id: incident.analysis_id.clone(),
        database: incident.database.clone(),
        display: incident.display.clone(),
        finding: Finding {
            base: culprit_model::finding::Finding {
                id: crate::FindingId::new(&check, "derived").unwrap(),
                check,
                category: Category::Queries,
                severity: Severity::Low,
                actionability: Actionability::Information,
                confidence: Confidence::High,
                title: "Derived finding".into(),
                summary: "Retained context".into(),
                subject: Subject { kind: SubjectKind::Database, name: "shop".into() },
                impact: Default::default(),
                metrics: vec![],
                queries: vec![],
                fix: None,
                verify: vec![],
                verification_basis: Default::default(),
                caveats: vec![],
                last_seen: None,
                inactive: false,
                facts: Default::default(),
            },
        },
        inputs: vec![incident.revision_reference.clone()],
        query: None,
        cause: None,
        guidance: DerivedGuidance::HistoricalRequiresFreshVerification,
    };
    let change = DerivedChange {
        analysis_id: incident.analysis_id.clone(),
        database: incident.database.clone(),
        display: incident.display.clone(),
        change: crate::ChangeEvent::new(EventKind::Mark, EventSource::Mark, "deploy", "2020-01-01T00:00:00Z", "Marker"),
        inputs: vec![incident.revision_reference.clone()],
    };

    for (mut record, expected) in [
        (actor.into(), "telemetry.export.activity_source_present"),
        (TelemetryRecord::DiagnosticCheckpoint(checkpoint), "telemetry.export.checkpoint_source_is_diagnostics"),
        (
            TelemetryRecord::DerivedIncident(Box::new(incident)),
            "telemetry.export.derived_incident_source_is_derived_diagnosis",
        ),
        (
            TelemetryRecord::DerivedFinding(Box::new(finding)),
            "telemetry.export.derived_finding_source_is_derived_diagnosis",
        ),
        (
            TelemetryRecord::DerivedChange(Box::new(change)),
            "telemetry.export.derived_change_source_is_derived_diagnosis",
        ),
    ] {
        let outer = record
            .for_export(&source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .err()
            .unwrap();
        assert_eq!(outer.diagnostic().unwrap().locator(), Some("telemetry.export.stream_allowed"));
        let error = record
            .normalize_for_source(&source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .unwrap_err();
        assert_eq!(error.diagnostic().unwrap().locator(), Some(expected));
    }
}
