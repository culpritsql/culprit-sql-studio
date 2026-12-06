pub use culprit_model::dialect::{
    CatalogIdentifier, catalog_identifier_parts_for_grammar, statement_identifier_prefix_for_grammar,
};

#[cfg(test)]
mod tests {
    use super::{CatalogIdentifier, catalog_identifier_parts_for_grammar, statement_identifier_prefix_for_grammar};

    #[test]
    fn statement_identifier_prefix_matches_legacy_entry() {
        let answers = [
            "None",
            r#"Some("“sample”")"#,
            r#"Some("Store")"#,
            r#"Some("[order]]items]")"#,
            r#"Some("select")"#,
            r#"Some("orders")"#,
            r#"Some("\"a\\\"")"#,
        ];
        let mut expected = [
            0, 0, 0, 1, 0, 2, 3, 4, 5, 5, 5, 1, 6, 2, 0, 4, 5, 5, 5, 1, 6, 2, 0, 4, 5, 0, 5, 1, 0, 2, 0, 4, 0, 0, 0, 1,
            6, 2, 3, 4, 0, 0, 5, 0, 0, 2, 0, 4,
        ]
        .into_iter()
        .map(|index| answers[index]);
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let engine = owner.id();
            for sql in [
                "orders#batch,",
                "orders@batch,",
                "orders# note",
                "“sample”",
                r#""a\"b""#,
                "Store.Orders",
                "[order]]items]",
                "select",
            ] {
                assert_eq!(
                    format!("{:?}", statement_identifier_prefix_for_grammar(owner.grammar(), sql)),
                    expected.next().unwrap(),
                    "{engine:?}: {sql:?}"
                );
            }
        }
        assert!(expected.next().is_none());
    }

    #[test]
    fn catalog_identifier_parts_matches_legacy_entry() {
        let answers = [
            r#"Some([("Store", true), ("Orders", true)])"#,
            r#"Some([("Ärenden", true)])"#,
            "None",
            r#"Some([("shop", true), ("a.b]c", true)])"#,
            r#"Some([("select", true)])"#,
            r#"Some([("shop", true), ("“sample”", true)])"#,
            r#"Some([("store", false), ("orders", false)])"#,
            r#"Some([("Ärenden", false)])"#,
            r#"Some([("shop", false), ("a.b\"c", false)])"#,
            r#"Some([("shop", false), ("“sample”", false)])"#,
            r#"Some([("shop", true), ("a.b`c", true)])"#,
            r#"Some([("shop", true), ("a.b\"c", true)])"#,
            r#"Some([("Store", false), ("Orders", false)])"#,
            r#"Some([("shop", false), ("a.b`c", false)])"#,
            r#"Some([("select", false)])"#,
        ];
        let mut expected = [
            0, 1, 2, 2, 3, 4, 2, 2, 5, 2, 6, 7, 8, 2, 2, 2, 2, 2, 9, 2, 6, 7, 8, 2, 2, 2, 2, 2, 9, 2, 0, 1, 2, 10, 2,
            4, 2, 2, 5, 2, 0, 1, 11, 10, 3, 4, 2, 2, 5, 2, 12, 7, 8, 13, 2, 14, 2, 2, 2, 2,
        ]
        .into_iter()
        .map(|index| answers[index]);
        let spelling = |parts: Option<Vec<CatalogIdentifier>>| {
            parts.map(|parts| parts.into_iter().map(|p| p.into_parts()).collect::<Vec<_>>())
        };
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let engine = owner.id();
            for sql in [
                "Store.Orders",
                "Ärenden",
                r#"shop."a.b""c""#,
                "shop.`a.b``c`",
                "shop.[a.b]]c]",
                "select",
                r#"public."orders"#,
                r#"public."orders"tail"#,
                "shop.“sample”",
                "shop.orders.",
            ] {
                assert_eq!(
                    format!("{:?}", spelling(catalog_identifier_parts_for_grammar(owner.grammar(), sql))),
                    expected.next().unwrap(),
                    "{engine:?}: {sql:?}"
                );
            }
        }
        assert!(expected.next().is_none());
    }
}
