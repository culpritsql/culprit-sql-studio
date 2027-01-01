//! The bounded statement definition and its native row identity.

use culprit_model::{
    Counter, GrammarProfile, NativeQueryIdentity, Result,
    plan::{DefinitionPayload, PayloadUnavailable, shown_text},
};
use culprit_protocol::{CollectionStop, NativeRow, activity::PreviousRequest};

#[derive(
    Clone, Copy, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners,
)]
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

/// What the server calls a session whose transaction failed. It refuses every statement until the transaction ends.
const ABORTED: &str = "idle in transaction (aborted)";

/// Native text can be observed independently of a statement's identity or counters.
pub enum NativeStatementText {
    Present { text: String, cut: bool },
    Unavailable(PayloadUnavailable),
}

impl NativeStatementText {
    pub(crate) fn bounded(text: Option<String>, bytes: Option<Counter>, max_bytes: usize) -> Result<Self> {
        Ok(match text {
            Some(text) if text.len() <= max_bytes => Self::Present { text, cut: false },
            Some(_) => return Err(invalid()),
            None if bytes.is_some_and(|value| value.get() > max_bytes as u64) => {
                Self::Unavailable(PayloadUnavailable::Oversized)
            }
            None => Self::Unavailable(PayloadUnavailable::Missing),
        })
    }

    pub fn definition(text: Option<String>, bytes: Option<Counter>, limit: usize) -> Result<Self> {
        match text.as_deref() {
            Some("<insufficient privilege>") => Ok(NativeStatementText::Unavailable(PayloadUnavailable::Restricted)),
            Some("<command string not enabled>") => Ok(NativeStatementText::Unavailable(PayloadUnavailable::Missing)),
            Some(text) if text.trim().is_empty() => Ok(NativeStatementText::Unavailable(PayloadUnavailable::Missing)),
            _ => Self::bounded(text, bytes, limit),
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Present { text, .. } => Some(text),
            Self::Unavailable(_) => None,
        }
    }

    /// The original text for the live view of a session, or why there's none.
    pub fn shown(&self) -> std::result::Result<String, PayloadUnavailable> {
        match self {
            Self::Present { text, cut } => Ok(shown_text(text, *cut).into_owned()),
            Self::Unavailable(reason) => Err(*reason),
        }
    }

    /// The server kept only the beginning of the text.
    pub(crate) fn with_cut(mut self, is_cut: bool) -> Self {
        if let Self::Present { cut, .. } = &mut self {
            *cut = is_cut;
        }
        self
    }

    /// A cut text still says who sent it, but it's no whole template.
    pub fn origin(&self, grammar: &GrammarProfile) -> (culprit_model::workload::StatementOrigin, Option<String>) {
        use culprit_model::workload::StatementOrigin;
        self.text().map_or((StatementOrigin::Unknown, None), |raw| {
            let (origin, template) = StatementOrigin::from_sql_for_grammar(raw, grammar);
            let whole = matches!(self, Self::Present { cut: false, .. });
            (origin, template.filter(|_| whole).map(culprit_model::Digest::into_string))
        })
    }

    /// The text that the server shows for a session that runs nothing. It ended, so nobody may read it as current. In an
    /// aborted transaction it failed or was refused, and the server doesn't say why. So nobody knows whether it understood
    /// the text, for example `name = Mary`, and the masking leaves names readable.
    pub fn previous(&self, state: &str, grammar: &GrammarProfile) -> PreviousRequest {
        let text = match self {
            Self::Present { .. } if state == ABORTED => {
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotUnderstood }
            }
            _ => self.payload(grammar),
        };
        PreviousRequest::Statement { text }
    }

    pub fn payload(&self, grammar: &GrammarProfile) -> DefinitionPayload {
        match self {
            Self::Present { text, cut } => DefinitionPayload::sql_with_grammar(text, grammar).with_cut(*cut),
            Self::Unavailable(reason) => DefinitionPayload::Unavailable { reason: *reason },
        }
    }
}

/// Text and its owner-qualified identity travel together from decode to publication.
/// This in-memory receipt cannot be deserialized or assigned another key after capture.
pub struct CapturedStatement {
    identity: NativeQueryIdentity,
    text: Option<String>,
    text_bytes: Option<Counter>,
}

impl StatementDefinition {
    pub fn capture(self, database_key: &str, identity: NativeQueryIdentity) -> Result<CapturedStatement> {
        if !self.identity.matches(&identity, database_key) {
            return Err(invalid());
        }
        Ok(CapturedStatement { identity, text: self.text, text_bytes: self.text_bytes })
    }
}

impl CapturedStatement {
    pub fn identity(&self) -> &NativeQueryIdentity {
        &self.identity
    }

    pub fn bind(
        self,
        source: &impl culprit_protocol::query_definitions::DefinitionSource,
        max_sql_bytes: usize,
        grammar: &GrammarProfile,
    ) -> Result<culprit_protocol::query_definitions::QueryDefinition> {
        use culprit_protocol::query_definitions::{NativeDefinitionIdentity, QueryDefinition};

        let Self { identity, text, text_bytes } = self;
        let source_text_bytes = text_bytes.map(String::from);
        let text = NativeStatementText::definition(text, text_bytes, max_sql_bytes)?;
        let (origin, monitoring_template_id) = text.origin(grammar);
        Ok(QueryDefinition {
            id: identity.definition_id(source)?,
            identity,
            origin,
            monitoring_template_id,
            variant_family: None,
            context: Default::default(),
            context_available: false,
            source_text_bytes,
            sql: text.payload(grammar),
        })
    }
}

impl StatementIdentity {
    fn qualifiers(self, database_key: &str) -> [(&str, Option<String>); 3] {
        [
            (database_key, Some(self.database_oid.to_string())),
            ("userid", Some(self.user_oid.to_string())),
            ("toplevel", self.top_level.map(|value| value.to_string())),
        ]
    }

    fn matches(self, identity: &NativeQueryIdentity, database_key: &str) -> bool {
        identity.query_id == self.query_id.to_string()
            && self
                .qualifiers(database_key)
                .into_iter()
                .all(|(field, value)| identity.qualifiers.get(field) == value.as_ref())
    }

    pub fn qualified(self, database_key: &str) -> NativeQueryIdentity {
        let qualifiers = self
            .qualifiers(database_key)
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value)))
            .collect();
        NativeQueryIdentity { query_id: self.query_id.to_string(), qualifiers }
    }
}

/// A missing selected counter is distinct from a measured zero.
pub fn integer(row: &impl NativeRow, alias: &str) -> Result<Option<Counter>> {
    row.value(alias).flatten().map(|value| Counter::parse(value).map_err(|_| invalid())).transpose()
}

pub fn nonnegative(row: &impl NativeRow, alias: &str) -> Result<Option<f64>> {
    row.value(alias)
        .flatten()
        .map(|value| value.parse::<f64>().ok().filter(|value| value.is_finite() && *value >= 0.0).ok_or_else(invalid))
        .transpose()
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

pub fn definition(row: &impl NativeRow, alias: &str) -> Result<StatementDefinition> {
    let optional = |name| row.value(name).ok_or_else(invalid);
    Ok(StatementDefinition {
        identity: identity(row)?,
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
        assert!(definition(&row, "query").is_err());
        let definition = definition(&row, "sql").unwrap();
        assert_eq!(definition.text, None);
        assert_eq!(definition.text_bytes.unwrap().get(), 9_007_199_254_740_993);
    }

    #[test]
    fn native_definition_absence_keeps_identity_and_does_not_invent_text() {
        let native = StatementIdentity { database_oid: 42, user_oid: 7, query_id: -9, top_level: Some(true) };
        for (text, bytes, expected) in [
            (None, None, PayloadUnavailable::Missing),
            (None, Some(11), PayloadUnavailable::Oversized),
            (Some("<insufficient privilege>"), None, PayloadUnavailable::Restricted),
            (Some("<command string not enabled>"), None, PayloadUnavailable::Missing),
            (Some(" "), Some(1), PayloadUnavailable::Missing),
        ] {
            let definition = StatementDefinition {
                identity: native,
                text: text.map(str::to_owned),
                text_bytes: bytes.map(Counter::new),
            };
            assert_eq!(definition.identity.qualified("dbid").qualifiers["userid"], "7");
            let captured = definition.capture("dbid", native.qualified("dbid")).unwrap();
            let text = NativeStatementText::definition(captured.text, captured.text_bytes, 10);
            assert!(matches!(text,Ok(NativeStatementText::Unavailable(reason)) if reason == expected));
        }
        let measurements = Row([("calls", Some("9007199254740993")), ("elapsed", Some("NaN")), ("rows", None)]);
        assert_eq!(integer(&measurements, "calls").unwrap(), Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(integer(&measurements, "rows").unwrap(), None);
        assert!(nonnegative(&measurements, "elapsed").is_err());
    }
}
