//! The code that a request ran: all there is if the server named no statement in it, and else the procedure around it.
use crate::{GrammarProfile, NativeIdentity, plan::DefinitionPayload};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Room for a schema and a name of 128 characters each.
const MAX_MODULE_NAME_BYTES: usize = 1024;

/// Qualifies the digest of a masked text that isn't all of the batch.
const MASKED_BEGINNING: &str = "masked-beginning";

/// The server's handle of a batch or a procedure, or the name of a batch that its source shows without one. It is no
/// statement: counters, plans and Query Store are kept for each
/// statement, so this has a type of its own, and nothing there can be looked up with it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(transparent)]
pub struct CodeIdentity(NativeIdentity);

impl CodeIdentity {
    pub fn new(handle: NativeIdentity) -> Self {
        Self(handle)
    }

    pub fn is_valid(&self) -> bool {
        self.0.is_valid()
    }

    /// As the server knows it. Never for a text that somebody reads. `None` if a copy withheld it.
    pub fn for_the_server(&self) -> Option<&str> {
        self.0.for_the_server()
    }

    pub fn qualifier(&self, name: &str) -> Option<&str> {
        self.0.qualifiers.get(name).map(String::as_str)
    }

    /// The statement is part of this code: it has the same handle, and more qualifiers that say where it is.
    pub fn contains(&self, statement: &NativeIdentity) -> bool {
        (&self.0.id, &self.0.original) == (&statement.id, &statement.original)
            && self.0.qualifiers.iter().all(|(name, value)| statement.qualifiers.get(name) == Some(value))
    }
}

/// Whether the server named the current statement of a request, and if not, why. Only the reader of an engine can tell.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(rename_all = "kebab-case")]
pub enum CodePhase {
    /// The server was still compiling the code.
    Compiling,
    /// The server named the statement, so this is only the procedure around it.
    Running,
    /// The last statement had ended, but the request hadn't.
    Ended,
    Unknown,
}

/// The code of a request. Next to a current statement it is the procedure that the statement belongs to.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(deny_unknown_fields)]
pub struct RequestCode {
    pub identity: CodeIdentity,
    pub content: CodeContent,
    pub phase: CodePhase,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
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
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(deny_unknown_fields)]
pub struct NameLookup {
    pub command: String,
    pub permission: String,
}

impl NameLookup {
    pub fn is_valid(&self) -> bool {
        is_shown(&self.command) && is_shown(&self.permission)
    }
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
    /// What a session sent, from a source that has its text and not the server's handle. The masked text names it, so
    /// nobody can confirm a guess about a value with that name. `None` without a text.
    pub fn sent(text: DefinitionPayload) -> Option<Self> {
        let of = if text.is_cut() { MASKED_BEGINNING } else { "masked-text" };
        let identity = CodeIdentity::new(NativeIdentity::new(text.digest()?.as_str()).qualified("of", of));
        Some(Self { identity, content: CodeContent::Batch { text }, phase: CodePhase::Unknown })
    }

    pub fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && match &self.content {
                CodeContent::Unknown => true,
                CodeContent::Batch { text } => text.is_valid(),
                CodeContent::Module { object, name, lookup } => {
                    object.is_valid()
                        && name.as_deref().is_none_or(is_shown)
                        && lookup.as_ref().is_none_or(|lookup| name.is_none() && lookup.is_valid())
                }
            }
    }

    /// Whether another code with this identity is the same one. Two long batches can begin in the same way.
    pub fn is_identified(&self) -> bool {
        self.identity.qualifier("of") != Some(MASKED_BEGINNING)
    }

    /// The procedure that this statement belongs to. A batch says nothing about its statement that the statement doesn't.
    pub fn surrounds(&self, statement: &NativeIdentity) -> bool {
        self.phase == CodePhase::Running
            && matches!(self.content, CodeContent::Module { .. })
            && self.identity.contains(statement)
    }

    /// Whether it says more than the server's handle: the text of the batch, or the name of the module.
    pub fn is_known(&self) -> bool {
        match &self.content {
            CodeContent::Unknown => false,
            CodeContent::Batch { text } => text.is_available(),
            CodeContent::Module { name, .. } => name.is_some(),
        }
    }

    /// The whole batch, if it was read.
    pub fn batch(&self) -> Option<&DefinitionPayload> {
        match &self.content {
            CodeContent::Batch { text } => Some(text),
            CodeContent::Unknown | CodeContent::Module { .. } => None,
        }
    }

    pub fn batch_mut(&mut self) -> Option<&mut DefinitionPayload> {
        match &mut self.content {
            CodeContent::Batch { text } => Some(text),
            CodeContent::Unknown | CodeContent::Module { .. } => None,
        }
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        if let Some(text) = self.batch_mut() {
            text.redact_for_grammar(grammar);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::PayloadUnavailable;

    fn code(handle: &str) -> CodeIdentity {
        CodeIdentity::new(NativeIdentity::new(handle).qualified("database", "7"))
    }

    #[test]
    fn a_name_has_at_most_1024_bytes() {
        let object = || NativeIdentity::new("42");
        let kept = |bytes: usize| {
            let CodeContent::Module { name, .. } = CodeContent::module(object(), Some("a".repeat(bytes)), None) else {
                unreachable!()
            };
            name.is_some()
        };
        assert!(kept(1_024));
        assert!(!kept(1_025));
    }

    #[test]
    fn a_statement_belongs_to_the_code_with_its_handle_and_with_everything_that_qualifies_the_code() {
        let code = code("AB").0.qualified("kind", "batch");
        let statement = code.clone().qualified("start", "0").qualified("end", "-1");
        let contains = |statement: &NativeIdentity| CodeIdentity::new(code.clone()).contains(statement);
        assert!(contains(&statement));
        assert!(contains(&code));
        assert!(!contains(&NativeIdentity { id: "CD".into(), ..statement.clone() }), "another handle");
        assert!(!contains(&statement.clone().qualified("database", "8")), "the same handle in another database");
        assert!(!contains(&NativeIdentity::new("AB").qualified("database", "7")), "nobody knows what kind it is");
        assert!(!contains(&NativeIdentity::new("AB")));
    }

    /// A statement gets the name of a procedure only if that one ran it. What a session sent last, and a batch, say no more
    /// than the statement itself.
    #[test]
    fn a_statement_runs_inside_a_procedure_only_if_that_one_is_running_now() {
        let procedure = CodeContent::module(NativeIdentity::new("42"), None, None);
        let batch = CodeContent::Batch { text: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing } };
        let mine = code("AB").0.qualified("start", "0");
        let surrounds = |content: &CodeContent, phase: CodePhase, statement: &NativeIdentity| {
            RequestCode { identity: code("AB"), content: content.clone(), phase }.surrounds(statement)
        };
        assert!(surrounds(&procedure, CodePhase::Running, &mine));
        assert!(!surrounds(&procedure, CodePhase::Unknown, &mine));
        assert!(!surrounds(&batch, CodePhase::Running, &mine));
        assert!(!surrounds(&procedure, CodePhase::Running, &code("CD").0), "a statement of another one");
    }

    #[test]
    fn a_batch_without_a_handle_goes_by_its_masked_text() {
        let sent = |text: &str| RequestCode::sent(DefinitionPayload::from_redacted_text(text.into())).unwrap();
        let batch = sent("EXECUTE dbo.close_shop @shop = ?");
        assert!(batch.is_valid() && batch.is_known());
        assert_eq!(batch, sent("EXECUTE dbo.close_shop @shop = ?"));
        assert_ne!(batch.identity, sent("EXECUTE dbo.open_shop @shop = ?").identity);
        assert_eq!(RequestCode::sent(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing }), None);
        let beginning = DefinitionPayload::from_redacted_text("EXECUTE dbo.close_shop @shop = ?".into()).with_cut(true);
        let beginning = RequestCode::sent(beginning).unwrap();
        assert!(batch.is_identified() && !beginning.is_identified() && beginning.identity != batch.identity);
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
        let is_known =
            |name: Option<&str>| content(CodeContent::module(object("42"), name.map(Into::into), None)).is_known();
        assert!(is_known(Some("dbo.load")) && !is_known(None), "without its name it's only a number");
    }
}
