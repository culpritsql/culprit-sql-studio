use culprit_model::dialect::{Dialect, IndexKeys, NewIndex, unique};

/// The pure MySQL and MariaDB SQL dialect.
pub struct Mysql;

impl Dialect for Mysql {
    fn quote(&self, ident: &str) -> String {
        format!("`{}`", ident.replace('`', "``"))
    }

    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        // InnoDB has no INCLUDE: secondary indexes already carry the primary key, so extra columns would have to become
        // keys. No partial indexes either.
        Some(format!(
            "CREATE {}INDEX {}\n    ON {} ({})\n    ALGORITHM=INPLACE LOCK=NONE;",
            unique(index),
            self.quote(index.name),
            index.target,
            key_source.render(self, index, false)
        ))
    }

    fn drop_index(&self, schema: &str, table: &str, index: &str) -> String {
        online_drop_index(&self.qualified(&[schema, table]), &self.quote(index))
    }

    fn drop_index_from_tokens(&self, table: &str, index: &str) -> Option<String> {
        Some(online_drop_index(table, index))
    }

    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Some(format!("ANALYZE TABLE {target};"))
    }

    fn end_session(&self, session: &str) -> Option<String> {
        Some(format!("KILL {session};"))
    }
}

/// Quote a MySQL/MariaDB single-quoted string literal, escaping both `\` (`\\`) and `'` (`''`).
///
/// Escaping backslashes prevents trailing backslashes from escaping the closing quote under the default `sql_mode`
/// (`NO_BACKSLASH_ESCAPES` off). When `NO_BACKSLASH_ESCAPES` is enabled on a server, a literal `\\` stays inside the
/// string literal as two backslashes rather than breaking out of it.
pub fn quote_string_literal(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '\'' => quoted.push_str("''"),
            other => quoted.push(other),
        }
    }
    quoted.push('\'');
    quoted
}

fn online_drop_index(table: &str, index: &str) -> String {
    // MariaDB's DROP INDEX takes no ALGORITHM/LOCK options; ALTER TABLE takes them on both.
    format!("ALTER TABLE {table} DROP INDEX {index}, ALGORITHM=INPLACE, LOCK=NONE;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_string_literal_escapes_backslashes_and_single_quotes() {
        assert_eq!(quote_string_literal("plain"), "'plain'");
        assert_eq!(quote_string_literal(r"end\"), r"'end\\'");
        assert_eq!(quote_string_literal(r"o'brien\"), r"'o''brien\\'");
    }
}
