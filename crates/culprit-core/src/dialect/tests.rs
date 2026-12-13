use culprit_model::dialect::grammar::{NewIndex, Online};

#[test]
fn a_name_can_never_end_its_quoting() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres_profile = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec();
    assert_eq!(
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL)
            .spec()
            .dialect()
            .quote("a]b")
            .unwrap(),
        "[a]]b]"
    );
    assert_eq!(
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL)
            .spec()
            .dialect()
            .quote("a`b")
            .unwrap(),
        "`a``b`"
    );
    assert_eq!(postgres_profile.dialect().quote("Orders").unwrap(), "\"Orders\"");
    assert_eq!(postgres_profile.dialect().quote("orders").unwrap(), "orders");
    assert_eq!(postgres_profile.dialect().quote("1st").unwrap(), "\"1st\"");
}

#[test]
fn indexes_are_built_without_blocking_where_the_engine_can_and_refused_when_unsupported() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres_profile = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec();
    let mysql_profile = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).spec();
    let clickhouse_profile =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).spec();
    let keys = vec!["customer_id".to_string()];
    let include = vec!["total".to_string(), "customer_id".to_string()];
    let index = |online| NewIndex {
        target: "x",
        unique: false,
        name: "ix_t_customer_id",
        keys: &keys,
        include: &include,
        filter: None,
        online,
    };
    let ms = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).spec().dialect();
    assert!(ms.create_index(&index(Online::Yes)).unwrap().ends_with("INCLUDE ([total])\n    WITH (ONLINE = ON);"));
    assert!(ms.create_index(&index(Online::Unknown)).unwrap().contains("-- Add WITH (ONLINE = ON)"));
    assert!(
        postgres_profile.dialect().create_index(&index(Online::No)).unwrap().starts_with("CREATE INDEX CONCURRENTLY")
    );
    assert!(
        mysql_profile.dialect().create_index(&index(Online::No)).unwrap().ends_with("ALGORITHM=INPLACE LOCK=NONE;")
    );
    let filtered = NewIndex { filter: Some("([is_deleted]=(0))"), ..index(Online::Yes) };
    assert_eq!(postgres_profile.dialect().end_session("42").as_deref(), Some("SELECT pg_terminate_backend(42);"));
    assert_eq!(
        mysql_profile.dialect().refresh_statistics("`shop`.`orders`").as_deref(),
        Some("ANALYZE TABLE `shop`.`orders`;")
    );
    assert!(ms.create_index(&filtered).unwrap().contains("\n    WHERE ([is_deleted]=(0))\n    WITH (ONLINE = ON);"));

    // Unsupported operations return None rather than SQL comments masquerading as executable DDL.
    assert!(clickhouse_profile.dialect().create_index(&index(Online::No)).is_none());
    assert!(clickhouse_profile.dialect().refresh_statistics("`analytics`.`events`").is_none());
    assert!(
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::SQLITE)
            .spec()
            .dialect()
            .end_session("1")
            .is_none()
    );
}
