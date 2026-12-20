use culprit_model::dialect::{Dialect, EmptyIdentifier, IndexKeys, NewIndex, unique};

/// The pure MySQL and MariaDB SQL dialect.
pub struct Mysql;

impl Dialect for Mysql {
    fn online_index_ddl(&self) -> culprit_model::OnlineIndexDdlKind {
        culprit_model::OnlineIndexDdlKind::InplaceLockNone
    }

    fn quote(&self, ident: &str) -> Result<String, EmptyIdentifier> {
        if ident.is_empty() {
            return Err(EmptyIdentifier);
        }
        Ok(format!("`{}`", ident.replace('`', "``")))
    }

    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        // InnoDB has no INCLUDE: secondary indexes already carry the primary key, so extra columns would have to become
        // keys. No partial indexes either.
        let name = self.quote(index.name).ok()?;
        let keys = key_source.render(self, index, false).ok()?;
        Some(format!(
            "CREATE {}INDEX {name}\n    ON {} ({keys})\n    ALGORITHM=INPLACE LOCK=NONE;",
            unique(index),
            index.target
        ))
    }

    fn drop_index(&self, schema: &str, table: &str, index: &str) -> String {
        match (self.qualified(&[schema, table]), self.quote(index)) {
            (Ok(table), Ok(index)) => online_drop_index(&table, &index),
            _ => String::new(),
        }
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

    fn create_index_advice(&self, index: &culprit_model::NewIndexSpec<'_>) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(frag::CREATE_KW);
        if index.unique {
            b.fragment(frag::UNIQUE_KW);
        }
        b.fragment(frag::INDEX_KW)
            .schema_object(index.name, EngineQuote)
            .fragment(frag::ON_NEWLINE)
            .relation(
                index.target,
                &frag::ADVICE_SYNTAX,
                &crate::profile::GRAMMAR,
                crate::PLAN_POLICY.plan.plan_ident_keep_parts,
                EngineQuote,
            )
            .fragment(frag::SPACE_OPEN_PAREN)
            .index_keys(index.keys, false, &frag::ADVICE_SYNTAX, EngineQuote)
            .fragment(frag::INPLACE_CREATE_SUFFIX);
        Some(b.build())
    }

    fn drop_index_advice(&self, schema: &str, table: &str, index: &str) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(frag::ALTER_TABLE)
            .qualified_relation(
                &[schema, table],
                &frag::ADVICE_SYNTAX,
                &crate::profile::GRAMMAR,
                crate::PLAN_POLICY.plan.plan_ident_keep_parts,
                EngineQuote,
            )
            .fragment(frag::DROP_INDEX_MID)
            .schema_object(index, EngineQuote)
            .fragment(frag::INPLACE_DROP_SUFFIX);
        Some(b.build())
    }

    fn refresh_statistics_advice(&self, target: culprit_model::AdviceRelation<'_>) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::Engine as EngineQuote, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(frag::ANALYZE_TABLE)
            .relation(
                target,
                &frag::ADVICE_SYNTAX,
                &crate::profile::GRAMMAR,
                crate::PLAN_POLICY.plan.plan_ident_keep_parts,
                EngineQuote,
            )
            .fragment(frag::SEMICOLON);
        Some(b.build())
    }

    fn end_session_advice(&self, session: &str) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::UnquotedDigits, AdviceSql, SensitiveKind};
        let mut b = AdviceSql::builder();
        b.fragment(frag::KILL).sensitive(SensitiveKind::SessionId, session, UnquotedDigits).fragment(frag::SEMICOLON);
        Some(b.build())
    }

    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        crate::advice_fragments::ADVICE_FRAGMENTS
    }

    fn advice_syntax(&self) -> Option<&'static culprit_model::AdviceSyntax> {
        Some(&crate::advice_fragments::ADVICE_SYNTAX)
    }
}

/// Quote a MySQL/MariaDB single-quoted string literal, escaping both `\` (`\\`) and `'` (`''`)
/// and rejecting NUL (`\0`) and Ctrl-Z (`\x1a`) bytes with a typed invalid-input error.
///
/// Sessions clear `NO_BACKSLASH_ESCAPES` during setup so backslash escaping is always interpreted
/// consistently on the server.
pub fn quote_string_literal(value: &str) -> culprit_model::Result<String> {
    if value.contains(['\0', '\x1a']) {
        return Err(culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")));
    }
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
    Ok(quoted)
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
        assert_eq!(quote_string_literal("plain").unwrap(), "'plain'");
        assert_eq!(quote_string_literal(r"end\").unwrap(), r"'end\\'");
        assert_eq!(quote_string_literal(r"o'brien\").unwrap(), r"'o''brien\\'");
    }

    #[test]
    fn quote_string_literal_rejects_nul_and_ctrl_z() {
        for bad in ["a\0b", "a\x1ab", "\0", "\x1a"] {
            let err = quote_string_literal(bad).expect_err(&format!("must reject {bad:?}"));
            assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "{bad:?}");
        }
    }
}
