//! Driver transaction framing for recorded PostgreSQL statement resolution; SQL and checks live in Knowledge.
use super::{elevated_read, not_its_own};
use crate::read::QueryRead;
use culprit_model::Result;
use culprit_pgwire_host::trust::{close_catalog, open_catalog};
use culprit_postgres_knowledge::statements::recorded::{ExpectedEntry, lookup};
use culprit_protocol::RecordedStatement;

pub(crate) async fn resolve(
    reader: &mut impl QueryRead,
    statement: RecordedStatement<'_>,
    profile: &culprit_model::Profile,
) -> Result<String> {
    let expected = ExpectedEntry::from_statement(statement)?;
    let elevated = elevated_read(reader).await?;
    let Some(expected) = expected else {
        return if elevated { Err(not_its_own()) } else { Ok(statement.sql().into()) };
    };
    if elevated && !expected.is_top_level() {
        return Err(not_its_own());
    }
    open_catalog(reader).await?;
    let result = lookup(reader, &expected, elevated, profile).await;
    close_catalog(reader, result).await
}

#[cfg(test)]
mod tests;
