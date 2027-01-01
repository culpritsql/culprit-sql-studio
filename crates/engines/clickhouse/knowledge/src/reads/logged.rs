//! Who sent a statement, and its text, as the log of queries and the list of processes have them.
use culprit_model::{
    ClientName,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
};

pub(super) const SAMPLE_BYTES: usize = 4096;
/// How a text ends that `log_queries_cut_to_length` has cut or left out.
const CUT_TEXT: &str = "[(](truncated|removed) [0-9]+ characters[)]$";

/// The most of one text that a read of the log takes, and which texts aren't whole there.
pub(super) fn whole_texts() -> [(&'static str, String); 2] {
    [("text_bytes", SAMPLE_BYTES.to_string()), ("cut_text", CUT_TEXT.into())]
}

/// The server writes `?..` for a list of values. Culprit can't read two dots as SQL and would show nothing.
pub(super) fn text_without_values(statement: &str, complete: u8, closed: u8) -> DefinitionPayload {
    saved_text(&statement.replace("?..", "?"), complete, closed)
}

pub(crate) fn logged_client(user: &str, application: &str, host: &str) -> ActivityClient {
    let named = |name: &str| (!name.is_empty()).then(|| ClientName::from(name));
    // The log has an IPv4 address in the form of IPv6, and only zeros if there was no connection.
    let host = host.strip_prefix("::ffff:").unwrap_or(host);
    let is_nowhere = matches!(host, "::" | "0.0.0.0");
    ActivityClient { application: named(application), user: named(user), host: named(host).filter(|_| !is_nowhere) }
}

/// Only a whole text is saved. A part of it would look like another query, and in one that ends within a string nobody
/// can tell where a value ends.
pub(crate) fn saved_text(sql: &str, complete: u8, closed: u8) -> DefinitionPayload {
    let grammar = culprit_clickhouse_portable::PROFILE.grammar;
    let reason = if complete != 1 {
        PayloadUnavailable::Oversized
    } else if closed != 1 {
        PayloadUnavailable::RedactionFailed
    } else if sql.is_empty() {
        PayloadUnavailable::Missing
    } else if culprit_model::sql::single_statement_for_grammar(sql, grammar).is_err() {
        PayloadUnavailable::RedactionFailed
    } else {
        return DefinitionPayload::sql_with_grammar(sql, grammar);
    };
    DefinitionPayload::Unavailable { reason }
}
