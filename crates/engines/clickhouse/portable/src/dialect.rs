use culprit_model::dialect::{Dialect, NewIndex};
use culprit_model::{Error, Result, t};

/// The pure ClickHouse SQL dialect.
pub struct ClickHouse;

impl Dialect for ClickHouse {
    fn quote(&self, ident: &str) -> String {
        format!("`{}`", ident.replace('\\', "\\\\").replace('`', "\\`"))
    }
    fn create_index(&self, _: &NewIndex) -> Option<String> {
        None
    }
    fn drop_index(&self, schema: &str, table: &str, index: &str) -> String {
        format!("ALTER TABLE {} DROP INDEX {};", self.qualified(&[schema, table]), self.quote(index))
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
        use culprit_model::{AdviceIdentifierQuote::Engine, AdviceSql};
        let mut b = AdviceSql::builder();
        b.text("ALTER TABLE ")
            .qualified_relation(&[schema, table], &crate::profile::GRAMMAR, Engine)
            .text(" DROP INDEX ")
            .schema_object(index, Engine)
            .text(";");
        Some(b.build())
    }

    fn refresh_statistics_advice(&self, _: culprit_model::AdviceRelation<'_>) -> Option<culprit_model::AdviceSql> {
        None
    }

    fn end_session_advice(&self, session: &str) -> Option<culprit_model::AdviceSql> {
        use culprit_model::{AdviceIdentifierQuote::StringLiteral, AdviceSql, SensitiveKind};
        validate_session_id(session).ok()?;
        let mut b = AdviceSql::builder();
        b.text("KILL QUERY WHERE query_id = ").sensitive(SensitiveKind::QueryId, session, StringLiteral).text(" SYNC;");
        Some(b.build())
    }
}

pub(super) fn validate_session_id(id: &str) -> Result<()> {
    if !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(Error::invalid(t!("core.engines.clickhouse.query_id")))
    }
}
