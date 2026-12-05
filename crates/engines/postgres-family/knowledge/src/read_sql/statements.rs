//! The bounded statement definition and its native row identity.

use culprit_model::{
    Counter, GrammarProfile, Result,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{CollectionStop, NativeRow};

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementIdentity {
    pub database_oid: u32,
    pub user_oid: u32,
    pub query_id: i64,
    pub top_level: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementDefinition {
    pub identity: StatementIdentity,
    pub text: Option<String>,
    pub text_bytes: Option<Counter>,
}

/// Native text can be observed independently of a statement's identity or counters.
pub enum NativeStatementText {
    Present(String),
    Unavailable(PayloadUnavailable),
}

impl NativeStatementText {
    pub(crate) fn bounded(text: Option<String>, bytes: Option<Counter>, max_bytes: usize) -> Result<Self> {
        Ok(match text {
            Some(text) if text.len() <= max_bytes => Self::Present(text),
            Some(_) => return Err(invalid()),
            None if bytes.is_some_and(|value| value.get() > max_bytes as u64) => {
                Self::Unavailable(PayloadUnavailable::Oversized)
            }
            None => Self::Unavailable(PayloadUnavailable::Missing),
        })
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Present(text) => Some(text),
            Self::Unavailable(_) => None,
        }
    }

    pub fn payload(&self, grammar: &GrammarProfile) -> DefinitionPayload {
        match self {
            Self::Present(text) => DefinitionPayload::sql_with_grammar(text, grammar),
            Self::Unavailable(reason) => DefinitionPayload::Unavailable { reason: *reason },
        }
    }
}

impl StatementDefinition {
    pub fn bounded_text(self, limit: usize) -> Result<NativeStatementText> {
        match self.text.as_deref() {
            Some("<insufficient privilege>") => Ok(NativeStatementText::Unavailable(PayloadUnavailable::Restricted)),
            Some("<command string not enabled>") => Ok(NativeStatementText::Unavailable(PayloadUnavailable::Missing)),
            Some(text) if text.trim().is_empty() => Ok(NativeStatementText::Unavailable(PayloadUnavailable::Missing)),
            _ => NativeStatementText::bounded(self.text, self.text_bytes, limit),
        }
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

pub fn identity(row: &impl NativeRow) -> Result<StatementIdentity> {
    let required = |field| row.value(field).flatten().filter(|value| !value.is_empty()).ok_or_else(invalid);
    let oid = |field| required(field)?.parse::<u32>().map_err(|_| invalid());
    let query_id_text = required("queryid")?;
    let query_id =
        query_id_text.parse::<i64>().ok().filter(|value| value.to_string() == query_id_text).ok_or_else(invalid)?;
    let top_level = row
        .value("toplevel")
        .map(|value| match value {
            Some("t" | "true" | "on" | "1") => Ok(true),
            Some("f" | "false" | "off" | "0") => Ok(false),
            _ => Err(invalid()),
        })
        .transpose()?;
    Ok(StatementIdentity { database_oid: oid("dbid")?, user_oid: oid("userid")?, query_id, top_level })
}

pub fn definition(row: &impl NativeRow, identity: StatementIdentity, alias: &str) -> Result<StatementDefinition> {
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

    struct Row<const N: usize>([(&'static str, Option<&'static str>); N]);

    impl<const N: usize> NativeRow for Row<N> {
        fn value(&self, column: &str) -> Option<Option<&str>> {
            self.0.iter().find(|(name, _)| *name == column).map(|(_, value)| *value)
        }
    }

    #[test]
    fn statement_definition_refuses_missing_alias_and_preserves_known_null_and_exact_size() {
        let row = Row([
            ("dbid", Some("23")),
            ("userid", Some("7")),
            ("queryid", Some("-42")),
            ("sql", None),
            ("source_text_bytes", Some("9007199254740993")),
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
