use culprit_model::{AdviceDisclosure, AdviceIndexKeys, AdviceRelation, AdviceSql, NewIndexSpec};

#[test]
fn indexes_preserve_range_access_and_session_actions_require_node_identity() {
    let keys = vec!["created_at".into(), "id DESC".into()];
    let dialect = crate::PROFILE.dialect();
    let granted = |sql: Option<AdviceSql>| {
        sql.unwrap().render(AdviceDisclosure::Granted, dialect, crate::PROFILE.grammar()).unwrap()
    };
    let sql = granted(dialect.create_index_advice(&NewIndexSpec {
        target: AdviceRelation::Qualified { schema: "public", table: "orders" },
        unique: false,
        name: "by_time",
        keys: AdviceIndexKeys::Catalog(&keys),
        include: &[],
        filter: None,
        online: culprit_model::dialect::grammar::Online::Unknown,
        parts: &[],
    }));
    assert!(sql.contains("(created_at ASC, id DESC)"));
    assert!(!sql.contains("CONCURRENTLY"));
    assert!(dialect.end_session_advice("42").is_none());
    let sql = granted(dialect.end_session_advice("3d2d9e10-555b-4ae2-a683-a8402505e416/42/2026-10-23T21:00:00Z"));
    assert!(sql.contains("a.backend_start = ") && sql.contains("a.backend_type = 'client backend'"), "{sql}");
    assert!(sql.contains("= '3d2d9e10555b4ae2a683a8402505e416')") && sql.ends_with(", true);"), "{sql}");
    // A cluster can list its nodes by name, and behind the connection manager the port is another one.
    assert!(sql.contains("'listen_addresses'") && !sql.contains("'port'"), "{sql}");
    assert!(!sql.contains("yb_get_local_tserver_uuid"), "2025.2 has no such function: {sql}");
}
