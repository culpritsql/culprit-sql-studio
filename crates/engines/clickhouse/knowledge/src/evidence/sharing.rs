use super::*;
use culprit_model::{hide_secrets, redact::HiddenValues};
use culprit_protocol::redact::FactShareDisposition;

impl ClickHouseObservation {
    /// Keep measurements and schema objects, or refuse a row that isn't whole.
    pub fn redact_for_sharing(&mut self, hidden: &mut HiddenValues) -> Result<()> {
        match self.row_mut().share(hidden) {
            FactShareDisposition::Keep => Ok(()),
            _ => Err(CollectionStop::InvalidPage.error()),
        }
    }
}

impl ClickHouseExecution {
    pub(crate) fn redact_for_sharing(&mut self) {
        for table in &mut self.tables {
            project_relation(table, &self.focus.database);
        }
        if let Some(client) = &mut self.client {
            client.hide_secrets();
        }
        self.redact_statement();
        self.focus.redact_for_sharing();
    }

    pub(crate) fn redact_statement(&mut self) {
        if let Some(statement) = &mut self.statement {
            statement.redact_for_grammar(culprit_clickhouse_portable::PROFILE.grammar);
        }
    }
}

impl ClickHouseRequestIdentity {
    pub(crate) fn redact_for_sharing(&mut self) {
        hide_secrets([&mut self.node, &mut self.database, &mut self.query_id]);
    }
}

/// A captured reference can name a different database. Use the grammar to withhold unverified qualifiers.
pub(crate) fn project_relation(name: &mut String, database: &str) {
    if name.is_empty() {
        return;
    }
    let grammar = culprit_clickhouse_portable::PROFILE.grammar;
    let project = |name: &str| {
        culprit_model::sql::redact_identifier_chain_for_grammar(name, grammar).unwrap_or_else(|| "…".into())
    };
    *name = match name.strip_prefix(database).and_then(|suffix| suffix.strip_prefix('.')) {
        Some(leaf) => {
            let owner = culprit_model::without_secrets(database);
            let leaf = if leaf.contains('.') { "…".into() } else { project(leaf) };
            format!("{owner}.{leaf}")
        }
        None => project(name),
    };
}
