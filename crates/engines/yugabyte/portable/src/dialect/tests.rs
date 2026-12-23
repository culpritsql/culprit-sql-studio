use culprit_model::dialect::grammar::NewIndex;

#[test]
fn indexes_preserve_range_access_and_session_actions_require_node_identity() {
    let keys = vec!["created_at".into(), "id DESC".into()];
    let sql = crate::PROFILE
        .dialect()
        .create_index(&NewIndex {
            target: "public.orders",
            unique: false,
            name: "by_time",
            keys: &keys,
            include: &[],
            filter: None,
            online: culprit_model::dialect::grammar::Online::Unknown,
        })
        .unwrap();
    assert!(sql.contains("(created_at ASC, id DESC)"));
    assert!(!sql.contains("CONCURRENTLY"));
    let dialect = crate::PROFILE.dialect();
    assert!(dialect.end_session_advice("42").is_none());
    let sql = dialect
        .end_session_advice("3d2d9e10-555b-4ae2-a683-a8402505e416/42/2026-10-23T21:00:00Z")
        .unwrap()
        .render(culprit_model::AdviceDisclosure::Granted, dialect, crate::PROFILE.grammar())
        .unwrap();
    assert!(
        sql.contains("yb_get_local_tserver_uuid") && sql.contains("backend_start") && sql.contains("client backend")
    );
}
