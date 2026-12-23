use super::MssqlObjectIdentity;

#[test]
fn object_identity_preserves_generation_without_accepting_a_fabricated_offset() {
    let first = MssqlObjectIdentity {
        database_id: 5,
        object_id: 100,
        created_without_offset: "2026-11-10T07:00:00.123".into(),
    };
    assert!(first.is_valid());
    let mut recreated = first.clone();
    recreated.created_without_offset = "2026-11-10T07:01:00.123".into();
    assert_ne!(first.key().unwrap(), recreated.key().unwrap());
    recreated.created_without_offset.push('Z');
    assert!(!recreated.is_valid());
}
