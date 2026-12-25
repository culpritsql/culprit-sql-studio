//! What a request ran when the server named its text but no statement in it.
use culprit_model::{GrammarProfile, NativeIdentity, plan::DefinitionPayload};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Room for a schema and a name of 128 characters each.
const MAX_MODULE_NAME_BYTES: usize = 1024;

/// The server's handle of a batch or a procedure. It is no statement: counters, plans and Query Store are kept for each
/// statement, so this has a type of its own, and nothing there can be looked up with it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(transparent)]
pub struct CodeIdentity(NativeIdentity);

impl CodeIdentity {
    pub fn new(handle: NativeIdentity) -> Self {
        Self(handle)
    }

    pub fn is_valid(&self) -> bool {
        self.0.is_valid()
    }

    pub fn handle(&self) -> &str {
        &self.0.id
    }

    pub fn qualifier(&self, name: &str) -> Option<&str> {
        self.0.qualifiers.get(name).map(String::as_str)
    }

    /// The statement is part of this code: it has the same handle, and more qualifiers that say where it is.
    pub fn contains(&self, statement: &NativeIdentity) -> bool {
        self.0.id == statement.id
            && self.0.qualifiers.iter().all(|(name, value)| statement.qualifiers.get(name) == Some(value))
    }
}

/// Why the server named no current statement of a request. Only the reader of an engine can tell.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(rename_all = "kebab-case")]
pub enum CodePhase {
    /// The server was still compiling the code.
    Compiling,
    /// The last statement had ended, but the request hadn't.
    Ended,
    Unknown,
}

/// The code of a request without a current statement.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(deny_unknown_fields)]
pub struct RequestCode {
    pub identity: CodeIdentity,
    pub content: CodeContent,
    pub phase: CodePhase,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CodeContent {
    /// The handle doesn't say what it is, and no text was read for it.
    Unknown,
    /// Everything that the client sent at once. None of its statements can be told apart from the others.
    Batch { text: DefinitionPayload },
    /// A procedure or another module. Its name is missing if nobody looked it up, or if this login may not see it.
    Module {
        object: NativeIdentity,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        name: Option<String>,
        /// How a person finds the name that is missing here.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        lookup: Option<NameLookup>,
    },
}

/// The command that shows a name, and the right that it needs. The reader of the engine gives both.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(deny_unknown_fields)]
pub struct NameLookup {
    pub command: String,
    pub permission: String,
}

fn is_shown(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_MODULE_NAME_BYTES && !name.chars().any(char::is_control)
}

impl CodeContent {
    pub fn module(object: NativeIdentity, name: Option<String>, lookup: Option<NameLookup>) -> Self {
        let name = name.filter(|name| is_shown(name));
        let lookup = lookup.filter(|_| name.is_none());
        Self::Module { object, name, lookup }
    }
}

impl RequestCode {
    pub fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && match &self.content {
                CodeContent::Unknown => true,
                CodeContent::Batch { text } => text.is_valid(),
                CodeContent::Module { object, name, lookup } => {
                    object.is_valid()
                        && name.as_deref().is_none_or(is_shown)
                        && lookup.as_ref().is_none_or(|lookup| {
                            name.is_none() && is_shown(&lookup.command) && is_shown(&lookup.permission)
                        })
                }
            }
    }

    /// The whole batch, if it was read.
    pub fn batch(&self) -> Option<&DefinitionPayload> {
        match &self.content {
            CodeContent::Batch { text } => Some(text),
            CodeContent::Unknown | CodeContent::Module { .. } => None,
        }
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        if let CodeContent::Batch { text } = &mut self.content {
            text.redact_for_grammar(grammar);
        }
    }
}

/// What a request was doing when a row recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestWork<'a> {
    Statement(&'a NativeIdentity),
    Code(&'a CodeIdentity),
    /// The server named neither.
    Unnamed,
}

impl<'a> RequestWork<'a> {
    pub fn new(statement: Option<&'a NativeIdentity>, code: Option<&'a CodeIdentity>) -> Self {
        match (statement, code) {
            (Some(statement), _) => Self::Statement(statement),
            (None, Some(code)) => Self::Code(code),
            (None, None) => Self::Unnamed,
        }
    }

    /// Whether the same request, seen later, still does this work. From its code it goes on to a statement of that code.
    /// A statement that appears in any other request is new work, and so is other code.
    pub fn goes_on_as(self, now: RequestWork<'_>) -> bool {
        match (self, now) {
            (Self::Statement(before), RequestWork::Statement(now)) => before == now,
            (Self::Code(before), RequestWork::Code(now)) => before == now,
            (Self::Code(before), RequestWork::Statement(now)) => before.contains(now),
            (Self::Unnamed, RequestWork::Unnamed) => true,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::PayloadUnavailable;

    fn code(handle: &str) -> CodeIdentity {
        CodeIdentity::new(NativeIdentity::new(handle).qualified("database", "7"))
    }

    fn statement(handle: &str, database: &str) -> NativeIdentity {
        NativeIdentity::new(handle).qualified("database", database).qualified("start", "0")
    }

    #[test]
    fn a_request_goes_on_from_its_code_to_a_statement_of_it_and_never_back() {
        let (batch, other) = (code("AB"), code("CD"));
        let (first, foreign, elsewhere) = (statement("AB", "7"), statement("CD", "7"), statement("AB", "8"));
        let work = |statement| RequestWork::new(Some(statement), None);
        let before = RequestWork::new(None, Some(&batch));
        assert!(before.goes_on_as(work(&first)));
        assert!(before.goes_on_as(RequestWork::Code(&batch)));
        assert!(work(&first).goes_on_as(work(&first)));
        assert!(RequestWork::Unnamed.goes_on_as(RequestWork::new(None, None)));
        for (earlier, now) in [
            (before, work(&foreign)),
            (before, work(&elsewhere)),
            (before, RequestWork::Code(&other)),
            (before, RequestWork::Unnamed),
            (work(&first), before),
            (work(&first), work(&foreign)),
            (RequestWork::Unnamed, before),
            (RequestWork::Unnamed, work(&first)),
        ] {
            assert!(!earlier.goes_on_as(now), "{earlier:?} -> {now:?}");
        }
    }

    #[test]
    fn a_statement_is_named_before_the_code_around_it() {
        let (batch, first) = (code("AB"), statement("AB", "7"));
        assert_eq!(RequestWork::new(Some(&first), Some(&batch)), RequestWork::Statement(&first));
    }

    #[test]
    fn code_needs_a_handle_and_a_name_that_can_be_shown() {
        let content = |content| RequestCode { identity: code("AB"), content, phase: CodePhase::Unknown };
        let nameless = CodeIdentity::new(NativeIdentity::new(""));
        assert!(content(CodeContent::Unknown).is_valid());
        assert!(!RequestCode { identity: nameless, ..content(CodeContent::Unknown) }.is_valid());
        let object = |id| NativeIdentity::new(id).qualified("database_id", "7");
        assert!(content(CodeContent::module(object("42"), None, None)).is_valid());
        assert!(!content(CodeContent::module(object(""), None, None)).is_valid());
        for name in ["dbo.load".into(), "a".repeat(MAX_MODULE_NAME_BYTES)] {
            let named = CodeContent::Module { object: object("42"), name: Some(name.clone()), lookup: None };
            assert_eq!(CodeContent::module(object("42"), Some(name), None), named);
            assert!(content(named).is_valid());
        }
        for name in [String::new(), "dbo.lo\nad".into(), "a".repeat(MAX_MODULE_NAME_BYTES + 1)] {
            let named = CodeContent::Module { object: object("42"), name: Some(name.clone()), lookup: None };
            assert!(!content(named).is_valid());
            assert_eq!(
                CodeContent::module(object("42"), Some(name), None),
                CodeContent::module(object("42"), None, None)
            );
        }
        let lookup = |command: &str, permission: &str| {
            Some(NameLookup { command: command.into(), permission: permission.into() })
        };
        let how = || lookup("NAME OF 42", "SEE NAMES");
        assert!(content(CodeContent::module(object("42"), None, how())).is_valid());
        for useless in [lookup("", "SEE NAMES"), lookup("NAME OF 42", "")] {
            assert!(!content(CodeContent::module(object("42"), None, useless)).is_valid());
        }
        let known = CodeContent::module(object("42"), Some("dbo.load".into()), how());
        assert_eq!(known, CodeContent::module(object("42"), Some("dbo.load".into()), None), "nobody has to look it up");
        let both = CodeContent::Module { object: object("42"), name: Some("dbo.load".into()), lookup: how() };
        assert!(!content(both).is_valid());
        let text = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
        assert_eq!(content(CodeContent::Batch { text: text.clone() }).batch(), Some(&text));
        assert_eq!(content(CodeContent::module(object("42"), None, None)).batch(), None);
    }
}
