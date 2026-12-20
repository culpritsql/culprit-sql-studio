use culprit_model::dialect::{Dialect, EmptyIdentifier, NewIndex};
use culprit_model::{Error, Result, t};

/// The pure ClickHouse SQL dialect.
pub struct ClickHouse;

impl Dialect for ClickHouse {
    fn quote(&self, ident: &str) -> Result<String, EmptyIdentifier> {
        if ident.is_empty() {
            return Err(EmptyIdentifier);
        }
        Ok(format!("`{}`", ident.replace('\\', "\\\\").replace('`', "\\`")))
    }
    fn create_index(&self, _: &NewIndex) -> Option<String> {
        None
    }
    fn drop_index(&self, schema: &str, table: &str, index: &str) -> String {
        match (self.qualified(&[schema, table]), self.quote(index)) {
            (Ok(table), Ok(index)) => format!("ALTER TABLE {table} DROP INDEX {index};"),
            _ => String::new(),
        }
    }
    fn refresh_statistics(&self, _: &str) -> Option<String> {
        None
    }
    fn end_session(&self, session: &str) -> Option<String> {
        validate_session_id(session).is_ok().then(|| {
            format!("KILL QUERY WHERE query_id = '{}' SYNC;", session.replace('\\', "\\\\").replace('\'', "\\'"))
        })
    }

    fn create_index_advice(&self, _: &culprit_model::NewIndexSpec<'_>) -> Option<culprit_model::AdviceSql> {
        None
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
            .fragment(frag::SEMICOLON);
        Some(b.build())
    }

    fn refresh_statistics_advice(&self, _: culprit_model::AdviceRelation<'_>) -> Option<culprit_model::AdviceSql> {
        None
    }

    fn end_session_advice(&self, session: &str) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments as frag;
        use culprit_model::{AdviceIdentifierQuote::StringLiteral, AdviceSql, SensitiveKind};
        validate_session_id(session).ok()?;
        let mut b = AdviceSql::builder();
        b.fragment(frag::KILL_QUERY_PREFIX)
            .sensitive(SensitiveKind::QueryId, session, StringLiteral)
            .fragment(frag::SYNC_SEMI);
        Some(b.build())
    }

    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        crate::advice_fragments::ADVICE_FRAGMENTS
    }

    fn advice_syntax(&self) -> Option<&'static culprit_model::AdviceSyntax> {
        Some(&crate::advice_fragments::ADVICE_SYNTAX)
    }
}

pub(super) fn validate_session_id(id: &str) -> Result<()> {
    if !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(Error::invalid(t!("core.engines.clickhouse.query_id")))
    }
}
