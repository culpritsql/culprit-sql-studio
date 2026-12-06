use super::*;
use crate::{resources::test_support::replace, value::Val};
use culprit_core::telemetry::{DefinitionPayload, ObjectDefinitionFact, ObjectDefinitionRecord, PayloadUnavailable};
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
pub(crate) use super::fixture::row;
#[test]
fn native_flags_and_literal_versions_survive_redaction_without_turning_unknown_bodies_into_absence() {
    let native = decode(&row(), MAX_CATALOG_EXPRESSION_BYTES).unwrap();
    assert!(native.disabled && !native.trusted && !native.not_for_replication);
    let first = ObjectDefinitionRecord::new(
        crate::sources::CHECK_CONSTRAINTS.name.into(),
        ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlCheckConstraint(Box::new(native)),
        )),
    )
    .unwrap();
    let DefinitionPayload::Available { text, .. } = first.fact.definition_payloads().next().unwrap().payload else {
        panic!("bounded definition")
    };
    assert!(!text.contains("42"));
    let changed = replace(&row(), &[("definition_value", Val::Text("([amount]>=(43))".into()))]);
    let second = ObjectDefinitionRecord::new(
        crate::sources::CHECK_CONSTRAINTS.name.into(),
        ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlCheckConstraint(Box::new(
                decode(&changed, MAX_CATALOG_EXPRESSION_BYTES).unwrap(),
            )),
        )),
    )
    .unwrap();
    assert_eq!(first.key, second.key);
    assert_ne!(first.version, second.version);
    let hidden = decode(
        &replace(&row(), &[("definition_bytes", Val::Null), ("definition_value", Val::Null)]),
        MAX_CATALOG_EXPRESSION_BYTES,
    )
    .unwrap();
    assert!(matches!(
        hidden.definition.payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted }
    ));
    let oversized =
        decode(&replace(&row(), &[("definition_bytes", Val::Int(2048)), ("definition_value", Val::Null)]), 1024)
            .unwrap();
    assert!(matches!(
        oversized.definition.payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
    ));
}
#[test]
fn missing_or_malformed_native_flags_never_become_an_enabled_trusted_constraint() {
    for change in [
        ("is_disabled", Val::Null),
        ("is_not_trusted", Val::Int(2)),
        ("parent_column_id", Val::Int(-1)),
        ("definition_bytes", Val::Int(1)),
    ] {
        assert!(decode(&replace(&row(), &[change]), MAX_CATALOG_EXPRESSION_BYTES).is_err());
    }
}
