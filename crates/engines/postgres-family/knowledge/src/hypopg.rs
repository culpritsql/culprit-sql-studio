//! HypoPG statements shared by the PostgreSQL family. Each connection supplies its admitted dialect.
use culprit_model::sql::{
    creates_index_for_grammar,
    scanner::{RawSpan, ScanOptions, scan_spanned},
};
use culprit_model::{Dialect, Error, ErrorCode, GrammarProfile, Result, message, t};

use culprit_protocol::text_query::{QueryRead, Row, query_one};

const NAMESPACE_SQL: &str = "SELECT n.nspname AS schema FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'hypopg'";

pub async fn namespace(reader: &mut (impl QueryRead + ?Sized)) -> Result<Option<String>> {
    Ok(query_one(reader, NAMESPACE_SQL).await?.and_then(|row| row.text("schema")))
}

/// Reset the selected namespace and bind one candidate as a text parameter.
pub fn statements(namespace: Option<&str>, dialect: &dyn Dialect) -> Result<(String, String)> {
    let Some(namespace) = namespace.filter(|name| !name.is_empty() && !name.chars().any(char::is_control)) else {
        return Err(Error::new(ErrorCode::Unsupported, t!("provider.postgres.error.no_hypopg"))
            .with_hint(t!("provider.postgres.error.no_hypopg_hint")));
    };
    let schema = dialect.quote(namespace).map_err(|_| Error::invalid(t!("collection.invalid_source")))?;
    Ok((format!("SELECT {schema}.hypopg_reset()"), format!("SELECT * FROM {schema}.hypopg_create_index($1)")))
}

/// HypoPG returns an OID and a name. Older releases expose the name only
/// by position. A missing or empty name cannot authorize a comparison.
pub fn created_names(candidate: &str, rows: &[Row]) -> Result<Vec<String>> {
    let absent = || Error::invalid(message!("provider.postgres.error.no_virtual_index", statement = candidate));
    if rows.is_empty() {
        return Err(absent());
    }
    rows.iter()
        .map(|row| {
            let name = match row.value("indexname") {
                Some(value) => value.map(str::to_owned),
                None => row.text_at(1),
            };
            name.filter(|name| !name.is_empty()).ok_or_else(absent)
        })
        .collect()
}

/// The wire owner has admitted a single statement. Remove only HypoPG's unsupported
/// creation modifiers, preserving identifiers, expressions and literals as scanned.
pub fn candidate(statement: &str, grammar: &GrammarProfile) -> Result<String> {
    let invalid = || Error::invalid(t!("provider.pgwire.error.not_create_index"));
    if !creates_index_for_grammar(statement, grammar) {
        return Err(invalid());
    }
    let mut head = Vec::new();
    let mut body = String::new();
    scan_spanned(statement, ScanOptions::for_editor(grammar), |start, end, span| {
        let raw = &statement[start..end];
        let comment = matches!(span, RawSpan::LineComment { .. } | RawSpan::BlockComment { .. });
        if !body.is_empty() {
            body.push_str(if comment { " " } else { raw });
        } else if matches!(span,RawSpan::Word(word) if word.eq_ignore_ascii_case("ON")) {
            body.push_str(raw);
        } else if !comment && !matches!(span, RawSpan::Whitespace(_)) {
            head.push(raw);
        }
        true
    });
    if body.is_empty() || !head.first().is_some_and(|word| word.eq_ignore_ascii_case("CREATE")) {
        return Err(invalid());
    }
    let index = head.iter().position(|word| word.eq_ignore_ascii_case("INDEX")).ok_or_else(invalid)?;
    let mut suffix = &head[index + 1..];
    if let [word, rest @ ..] = suffix
        && word.eq_ignore_ascii_case("CONCURRENTLY")
    {
        suffix = rest;
    }
    if let [if_, not, exists, rest @ ..] = suffix
        && if_.eq_ignore_ascii_case("IF")
        && not.eq_ignore_ascii_case("NOT")
        && exists.eq_ignore_ascii_case("EXISTS")
    {
        suffix = rest;
    }
    let mut words = head[..=index].to_vec();
    words.extend_from_slice(suffix);
    words.push(body.trim_end());
    Ok(words.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn argument(statement: &str) -> Result<String> {
        candidate(statement, culprit_yugabyte_portable::PROFILE.grammar())
    }

    #[test]
    fn created_names_prefer_labels_and_require_a_name_for_each_returned_index() {
        let candidate = "CREATE INDEX on orders (id)";
        let named = Row::from_fields([
            ("indexname".into(), Some("by_name".into())),
            ("other".into(), Some("not_the_name".into())),
        ]);
        let positional = Row::from_fields([
            ("indexrelid".into(), Some("142".into())),
            ("legacy_label".into(), Some("by_position".into())),
        ]);
        assert_eq!(created_names(candidate, &[named.clone(), positional]).unwrap(), ["by_name", "by_position"]);
        assert!(created_names(candidate, &[]).is_err());
        for malformed in [
            Row::from_fields([("indexrelid".into(), Some("142".into()))]),
            Row::from_fields([("indexname".into(), None), ("other".into(), Some("not_the_name".into()))]),
            Row::from_fields([("indexrelid".into(), Some("142".into())), ("legacy_label".into(), Some(String::new()))]),
        ] {
            assert!(created_names(candidate, &[named.clone(), malformed]).is_err());
        }
    }

    #[test]
    fn the_extension_receives_create_index_without_unsupported_modifiers() {
        assert_eq!(
            argument("CREATE INDEX CONCURRENTLY idx_orders_user ON public.orders (user_id)").unwrap(),
            "CREATE INDEX idx_orders_user ON public.orders (user_id)"
        );
        assert_eq!(
            argument(
                "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_open ON public.orders (user_id) WHERE status = 'in  progress'"
            ).unwrap(),
            "CREATE UNIQUE INDEX idx_orders_open ON public.orders (user_id) WHERE status = 'in  progress'"
        );
    }

    #[test]
    fn preserve_quoted_modifiers_and_comment_markers_in_literals() {
        let candidate = r#"CREATE /* ON */ INDEX CONCURRENTLY "ix  ON  CONCURRENTLY" ON orders (id) WHERE status = $raw$-- a /* value */$raw$"#;
        assert_eq!(
            argument(candidate).unwrap(),
            r#"CREATE INDEX "ix  ON  CONCURRENTLY" ON orders (id) WHERE status = $raw$-- a /* value */$raw$"#
        );
    }

    #[test]
    fn reject_other_statements_and_incomplete_candidates() {
        for statement in ["DROP INDEX ix", "SELECT 'CREATE INDEX ix ON t(id)'", "CREATE INDEX ix"] {
            assert!(argument(statement).is_err());
        }
    }
}
