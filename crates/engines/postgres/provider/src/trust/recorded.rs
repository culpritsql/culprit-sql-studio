//! Driver transaction framing for recorded PostgreSQL statement resolution; SQL and checks live in Knowledge.
use super::{CATALOG_PATH, elevated_read, not_its_own};
use crate::{read::QueryRead, rows::Row};
use culprit_model::Result;
use culprit_postgres_knowledge::statements::recorded::{CATALOG_SQL, ENTRY_FIELDS, ExpectedEntry, NativeColumns};
use culprit_protocol::RecordedStatement;

fn entry_row(values: Vec<Option<String>>) -> Result<Row> {
    if values.len() != ENTRY_FIELDS.len() {
        return Err(not_its_own());
    }
    // Omitted native dimensions stay absent; present-but-NULL dimensions fail the expected-identity check.
    Ok(Row::from_fields(ENTRY_FIELDS.iter().zip(values).filter_map(|(key, value)| {
        if value.is_none() && matches!(*key, "toplevel" | "stats_since") { None } else { Some(((*key).into(), value)) }
    })))
}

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
    reader.batch_execute(&format!("BEGIN READ ONLY; {CATALOG_PATH}")).await?;
    let result = lookup(reader, &expected, elevated, profile).await;
    let cleanup = reader.batch_execute("ROLLBACK").await;
    match result {
        Ok(text) => cleanup.map(|_| text),
        Err(error) => Err(error),
    }
}

async fn lookup(
    reader: &mut impl QueryRead,
    expected: &ExpectedEntry,
    elevated: bool,
    profile: &culprit_model::Profile,
) -> Result<String> {
    let catalog = crate::read::query_one(reader, CATALOG_SQL).await?.ok_or_else(not_its_own)?;
    let columns = NativeColumns::from_row(&catalog, expected)?;
    let mut rows = reader.query_text_array(&columns.query(profile)?, expected.parameters(), 2).await?;
    if rows.len() != 1 {
        return Err(not_its_own());
    }
    let row = rows.pop().ok_or_else(not_its_own)?;
    let values = ENTRY_FIELDS
        .iter()
        .map(|name| row.try_get::<_, Option<String>>(*name))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(crate::connect::map_error)?;
    expected.text(&entry_row(values)?, elevated)
}

#[cfg(test)]
mod tests;
