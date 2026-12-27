//! Mutate only the synthetic native row input; the installed production membership/count guards stay unchanged.

use super::*;
use culprit_core::evidence::CommittedRange;
use culprit_protocol::TelemetryStream;

pub(super) async fn assert_checked_cohort(emulator: &Emulator, original: &CommittedRange, asof: &str) {
    let catalog = SchemaCatalog::new().unwrap();
    let schema = catalog.get(TelemetryStream::DerivedIncidents).unwrap();
    let eligible = culprit_store_adx::fixture_eligible(
        schema,
        culprit_evidence::analytical::semantics::EligibilityScope::Namespace,
    );
    let native_input = "    CulpritIncidentsV1\n";
    assert_eq!(eligible.matches(native_input).count(), 1);
    let contract = serde_json::to_string(&original.manifest().contract.id().unwrap()).unwrap();
    let store = serde_json::to_string(original.store_id()).unwrap();
    for (name, input, expected) in [
        (
            "FriendlySmokeExactDuplicate",
            "    CulpritIncidentsV1 | mv-expand CulpritFixtureDuplicate=dynamic([0,1]) | project-away CulpritFixtureDuplicate\n",
            1,
        ),
        (
            "FriendlySmokeUnpublishedSiblingBatch",
            "    CulpritIncidentsV1 | mv-expand BatchId=pack_array(BatchId,\"unpublished-fixture-batch\") to typeof(string)\n",
            0,
        ),
        ("FriendlySmokeExtremeOrdinal", "    CulpritIncidentsV1 | extend RowOrdinal=long(9223372036854775807)\n", 0),
    ] {
        let command = eligible.replacen("CulpritIncidentsV1NamespaceEligible(", &format!("{name}("), 1).replacen(
            native_input,
            input,
            1,
        );
        emulator.management(true, &command);
        let call = format!("{name}({contract},{store},datetime(2019),datetime({asof}))");
        assert_eq!(count(emulator, &call).await, expected, "{name}");
    }
}

/// Keep the publication and the original active revision. Lose only the later resolution's stored row.
pub(super) async fn missing_resolution(emulator: &Emulator, commands: &[String], label: &str, until: &str) {
    let cases = matrix::copied(commands, "FriendlySmokeAnswerCases", "FriendlySmokeMissingResolution");
    let table = "CulpritIncidentsV1";
    assert_eq!(cases.matches(table).count(), 1);
    let broken = cases.replacen(table, r#"(CulpritIncidentsV1 | where Lifecycle != "resolved")"#, 1);
    emulator.management(true, &broken);
    let call = format!("FriendlySmokeMissingResolution({label},datetime(2019),datetime({until}),now())");
    assert_eq!(
        count(emulator, &format!(r#"{call} | where Kind == "incident""#)).await,
        0,
        "an older active revision cannot replace a missing resolution"
    );
    assert!(
        count(emulator, &format!(r#"{call} | where Kind == "finding""#)).await > 0,
        "findings do not depend on incident rows"
    );
}
