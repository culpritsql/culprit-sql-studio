//! What a session ran last, while it runs nothing.
use culprit_model::{GrammarProfile, plan::DefinitionPayload};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{CodeContent, RequestCode};
use crate::SessionStatementContext;

/// The last request of a session that runs nothing. It's context, never the proven cause: a lock that the session
/// still holds can come from any earlier statement of its transaction. A missing text says why it's missing.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PreviousRequest {
    /// The server names the statement that ended last.
    Statement { text: DefinitionPayload },
    /// The server names only the batch or the module that the client sent last, and no statement in it.
    Code { code: RequestCode },
}

impl PreviousRequest {
    /// The text of the statement or of the whole batch. A module has a name instead.
    pub fn text(&self) -> Option<&DefinitionPayload> {
        match self {
            Self::Statement { text } => Some(text),
            Self::Code { code } => code.batch(),
        }
    }

    /// The procedure or other module that ran last, if its name was read.
    pub fn module(&self) -> Option<&str> {
        match self {
            Self::Code { code: RequestCode { content: CodeContent::Module { name, .. }, .. } } => name.as_deref(),
            Self::Code { .. } | Self::Statement { .. } => None,
        }
    }

    /// How a list of sessions labels this text.
    pub fn context(&self) -> SessionStatementContext {
        match self {
            Self::Statement { .. } => SessionStatementContext::PreviousStatement,
            Self::Code { .. } => SessionStatementContext::PriorSessionBatch,
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Statement { text } => text.is_valid(),
            Self::Code { code } => code.is_valid(),
        }
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        match self {
            Self::Statement { text } => text.redact_for_grammar(grammar),
            Self::Code { code } => code.redact_for_grammar(grammar),
        }
    }
}
