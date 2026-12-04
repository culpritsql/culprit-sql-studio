//! Decode the family statement identity while the provider still holds its native source witness.

use crate::{
    Row,
    helpers::{flag, integer, invalid, text},
};
use culprit_core::Result;
use culprit_model::Counter;
use culprit_postgres_family_portable::read_sql::statements::{StatementDefinition, StatementIdentity};

pub fn identity(row: &Row) -> Result<StatementIdentity> {
    Ok(StatementIdentity {
        database_oid: u32::try_from(integer(row, "dbid")?).map_err(|_| invalid())?,
        user_oid: u32::try_from(integer(row, "userid")?).map_err(|_| invalid())?,
        query_id: text(row, "queryid")?.parse().map_err(|_| invalid())?,
        top_level: row.value("toplevel").map(|_| flag(row, "toplevel")).transpose()?,
    })
}

pub fn definition(row: &Row, identity: StatementIdentity, alias: &str) -> Result<StatementDefinition> {
    let optional = |name| row.value(name).ok_or_else(invalid);
    Ok(StatementDefinition {
        identity,
        text: optional(alias)?.map(str::to_owned),
        text_bytes: optional("source_text_bytes")?.map(Counter::parse).transpose()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_definition_refuses_missing_alias_and_preserves_known_null_and_exact_size() {
        let row = Row::from_fields([
            ("dbid".into(), Some("23".into())),
            ("userid".into(), Some("7".into())),
            ("queryid".into(), Some("-42".into())),
            ("sql".into(), None),
            ("source_text_bytes".into(), Some("9007199254740993".into())),
        ]);
        let identity = identity(&row).unwrap();
        assert_eq!(identity.database_oid, 23);
        assert_eq!(identity.user_oid, 7);
        assert_eq!(identity.query_id, -42);
        assert!(definition(&row, identity.clone(), "query").is_err());
        let definition = definition(&row, identity, "sql").unwrap();
        assert_eq!(definition.text, None);
        assert_eq!(definition.text_bytes.unwrap().get(), 9_007_199_254_740_993);
    }
}
