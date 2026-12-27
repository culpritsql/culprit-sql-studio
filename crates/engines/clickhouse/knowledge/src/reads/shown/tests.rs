use super::*;

/// What ClickHouse 23.8 answered, beside whether the login saw both tables of `shop`.
#[test]
fn a_line_about_every_table_is_enough_unless_another_takes_something_back() {
    for (sees_all, lines) in [
        (true, &["GRANT SHOW TABLES ON shop.* TO small"][..]),
        (true, &["GRANT SHOW ON *.* TO small"]),
        (true, &["GRANT SELECT ON shop.* TO small"]),
        (
            true,
            &["GRANT CREATE TEMPORARY TABLE ON *.* TO small", "GRANT INSERT, SELECT ON *.* TO small WITH GRANT OPTION"],
        ),
        (false, &[]),
        (false, &["GRANT SHOW DATABASES ON shop.* TO small"]),
        (false, &["GRANT SHOW TABLES ON shop.orders TO small"]),
        (false, &["GRANT SHOW TABLES ON shoppen.* TO small"]),
        (false, &["GRANT SELECT(id) ON shop.orders TO small"]),
        (false, &["GRANT SHOW TABLES ON shop.* TO small", "REVOKE SHOW TABLES ON shop.lines FROM small"]),
        // The login saw both, but the line doesn't say what the role has.
        (false, &["GRANT reader TO small"]),
    ] {
        assert_eq!(is_on_every_table(lines, "shop", SHOW_TABLES), sees_all, "{lines:?}");
    }
    let tables = ["GRANT SHOW TABLES ON shop.* TO small"];
    assert!(!is_on_every_table(&tables, "shop", SHOW_COLUMNS), "it saw no column");
    assert!(is_on_every_table(&["GRANT SELECT ON shop.* TO small"], "shop", SHOW_COLUMNS));
}

#[test]
fn a_server_is_asked_what_it_understands() {
    for (version, right, sql) in [
        ("26.8.36.3", SHOW_TABLES, CHECK_TABLES_SQL),
        ("24.12.1.1614", SHOW_COLUMNS, CHECK_COLUMNS_SQL),
        ("24.11.5.49", SHOW_COLUMNS, OWN_GRANTS_SQL),
        ("23.8.4.69", SHOW_TABLES, OWN_GRANTS_SQL),
    ] {
        assert_eq!(statement(version, right), sql, "{version} {right}");
    }
}
