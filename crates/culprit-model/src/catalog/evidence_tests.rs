//! Public copies can omit native versions. Withholding never proves two definitions equal.
use super::{CatalogExpression, IndexStat, NativeCatalogDefinition};
use crate::{NativeIdentity, OriginalDigest, plan::DefinitionPayload};
use std::collections::BTreeMap;

#[test]
fn two_hidden_filters_do_not_establish_a_duplicate_index() {
    let index = |fingerprint: OriginalDigest| -> IndexStat {
        serde_json::from_value(serde_json::json!({
            "schema": "sales", "table": "orders", "name": "by_status", "kind": "btree",
            "columns": ["status"], "include": [], "filter": "status = ?",
            "is_unique": false, "is_primary_key": false, "is_clustered": false, "is_disabled": false,
            "filter_facts": { "fingerprint": fingerprint, "matching_queries": [] }
        }))
        .unwrap()
    };
    let hidden = index(OriginalDigest::withheld());
    assert!(!hidden.same_filter(&hidden));
    let known = index("a".repeat(64).into());
    assert!(known.same_filter(&known));
    assert!(!known.same_filter(&index("b".repeat(64).into())));
    assert!(!known.same_filter(&hidden));
}

#[test]
fn a_native_version_does_not_authorize_a_changed_expression_payload() {
    let mut expression = CatalogExpression::version_only("amount > 100");
    expression.payload = DefinitionPayload::from_redacted_text("amount > ?".into());
    assert!(expression.is_valid());
    let DefinitionPayload::Available { text, .. } = &mut expression.payload else { panic!() };
    text.push_str(" AND approved");
    assert!(!expression.is_valid());
}

fn definition() -> NativeCatalogDefinition {
    NativeCatalogDefinition {
        identity: NativeIdentity::new("order_status"),
        object_type: "index".to_owned(),
        definition: None,
        predicate: None,
        properties: BTreeMap::new(),
        digests: BTreeMap::new(),
    }
}

#[test]
fn database_expression_versions_have_a_bounded_named_roster() {
    let mut object = definition();
    object.digests.insert("predicate".into(), "a".repeat(32).into());
    object.digests.insert("default".into(), OriginalDigest::withheld());
    assert!(object.is_valid());
    object.digests.insert("".into(), OriginalDigest::withheld());
    assert!(!object.is_valid());
    object.digests.remove("");
    object.digests.insert("predicate".into(), "invalid".into());
    assert!(!object.is_valid());
    object.digests = (0..8).map(|i| (format!("field_{i}"), OriginalDigest::withheld())).collect();
    assert!(object.is_valid());
    object.digests.insert("one_too_many".into(), OriginalDigest::withheld());
    assert!(!object.is_valid());
}

#[test]
fn widespread_disappearances_can_mean_a_loss_of_visibility() {
    use crate::events::lost_catalog_visibility;
    assert!(lost_catalog_visibility(1, 0, 1));
    assert!(!lost_catalog_visibility(20, 1, 19));
    assert!(!lost_catalog_visibility(22, 11, 11));
    assert!(lost_catalog_visibility(21, 10, 11));
}
