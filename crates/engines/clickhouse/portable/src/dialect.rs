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
}

pub(super) fn validate_session_id(id: &str) -> Result<()> {
    if !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(Error::invalid(t!("core.engines.clickhouse.query_id")))
    }
}
