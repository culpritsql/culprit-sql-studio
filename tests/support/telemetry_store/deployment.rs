//! What the deployment of every telemetry store installs. A store includes this file in the tests of its `deployment`.
use super::super::{DeploymentAssets, EligibilityScope, eligibility};
use crate::catalog::SchemaCatalog;
use culprit_evidence::analytical::semantics::stream_semantics;

#[test]
fn gold_outputs_are_deployed_through_the_same_catalog_without_native_current_or_detector_rules() {
    let assets = DeploymentAssets::new().unwrap();
    let script = assets.script();
    let catalog = SchemaCatalog::new().unwrap();
    for (stream, name) in [
        (culprit_protocol::TelemetryStream::DerivedIncidents, "CulpritIncidentsV1"),
        (culprit_protocol::TelemetryStream::DerivedFindings, "CulpritFindingsV1"),
        (culprit_protocol::TelemetryStream::DerivedChanges, "CulpritChangesV1"),
    ] {
        let schema = catalog.get(stream).unwrap();
        assert_eq!(schema.table(), name);
        assert!(script.contains(&format!("{name}Rows")));
        assert!(script.contains(&format!("{name}Eligible")));
        assert!(
            !script.contains(&format!("{name}Current")),
            "native lifecycle is in the row, not synthesized by KQL/SQL"
        );
    }
    for field in [
        "VictimSummary",
        "Participants",
        "WaitEdges",
        "SharedWaits",
        "ResponsibleParts",
        "AttributionStatus",
        "Headline",
        "Claims",
        "DeveloperAction",
        "Verification",
        "OriginalReference",
        "InputReferences",
    ] {
        assert!(script.contains(field), "{field}");
    }
}

#[test]
fn collector_connections_use_one_catalog_table_and_canonical_append_only_eligibility_without_native_heads() {
    let stream = culprit_protocol::TelemetryStream::CollectorConnections;
    let catalog = SchemaCatalog::new().unwrap();
    let schema = catalog.get(stream).unwrap();
    let assets = DeploymentAssets::new().unwrap();
    let semantics = stream_semantics(stream).unwrap();
    assert_eq!(schema.table(), "CulpritCollectorConnectionsV1");
    assert!(!semantics.latest_revision);
    assert!(semantics.current.is_none());
    assert!(assets.commands.contains(&eligibility::eligible(schema, EligibilityScope::Resource)));
    assert!(assets.commands.contains(&eligibility::rows(schema, EligibilityScope::Resource, false)));
    let script = assets.script();
    assert!(script.contains("CulpritCollectorConnectionsV1Eligible"));
    assert!(script.contains("CulpritCollectorConnectionsV1Rows"));
    assert!(!script.contains("CulpritCollectorConnectionsV1Current"));
    for name in [
        "ConnectionId",
        "RouteRevision",
        "ConnectionName",
        "Purpose",
        "OriginalAttempt",
        "OriginalStatus",
        "OriginalStop",
        "OriginalEvidence",
        "CollectorOutcome",
        "ConnectionOutcome",
        "SourceWork",
        "CollectorStartedAt",
        "CollectorFinishedAt",
        "CollectorElapsedMs",
        "OrderedCollectorClocks",
        "ConnectionPhases",
        "OriginalSourceQueries",
        "NativeTargetLink",
        "Details",
    ] {
        assert!(schema.columns().iter().any(|column| column.name == name), "{name}");
    }
}
