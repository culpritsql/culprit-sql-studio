//! The logs of ClickHouse write an unusual name in quotes: shop.`my-events`. Every other system table has it as it is, and so has
//! everything that Culprit compares it with.

pub(crate) fn plain_name(logged: &str) -> String {
    let (mut name, mut is_quoted) = (String::with_capacity(logged.len()), false);
    let mut letters = logged.chars();
    while let Some(letter) = letters.next() {
        match letter {
            '`' => is_quoted = !is_quoted,
            '\\' if is_quoted => name.extend(letters.next()),
            _ => name.push(letter),
        }
    }
    name
}

/// Whether the log names this table for a query.
pub(crate) fn names_table(logged: &[String], database: &str, table: &str) -> bool {
    let wanted = format!("{database}.{table}");
    logged.iter().any(|name| plain_name(name) == wanted)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ClickHouse 25.8 and 26.8 wrote these for tables with such names.
    #[test]
    fn a_logged_name_is_the_one_that_other_system_tables_have() {
        for (logged, table) in [
            ("shop.events", "events"),
            ("shop.`my-events`", "my-events"),
            ("shop.`two words`", "two words"),
            ("shop.`a\\`b`", "a`b"),
            ("shop.`a\\\\b`", "a\\b"),
            ("shop.`größe`", "größe"),
        ] {
            let logged = [logged.to_owned()];
            assert!(names_table(&logged, "shop", table), "{logged:?}");
            assert!(!names_table(&logged, "shop", "other") && !names_table(&logged, "other", table), "{logged:?}");
        }
        assert!(names_table(&["`my-shop`.events".into()], "my-shop", "events"), "a database can have such a name too");
    }
}
