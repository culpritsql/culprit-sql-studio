use super::answer_sql;

/// A login without `pg_read_all_stats` gets no table from the list of builds, and a standby doesn't have the builds of
/// its primary.
#[test]
fn the_question_needs_nothing_that_the_server_hides() {
    for version in [110_000, 120_000, 180_000] {
        let sql = answer_sql(version);
        let list = if version >= 120_000 { "pg_stat_progress_create_index" } else { "pg_stat_activity" };
        assert_eq!(sql.matches(&format!("FROM {list}")).count(), 2, "{version}: {sql}");
        assert!(!sql.contains("p.relid") && !sql.contains("index_relid"), "{version}: hidden from other logins");
        let place = |part: &str| sql.find(part).unwrap_or_else(|| panic!("{part} in {sql}"));
        let parts = place("i.relkind = 'I' THEN 'incomplete'");
        assert!(parts < place("pg_is_in_recovery()"), "{version}: the catalog of a standby has the parts, too");
        assert!(place("pg_is_in_recovery() THEN NULL") < place("NOT EXISTS"), "{version}: a standby lists no build");
        assert!(place("NOT EXISTS") < place("pg_locks"), "{version}: the locks only while something is being built");
    }
}
