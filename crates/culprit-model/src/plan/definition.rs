//! A definition and its digest, independent of capture identity. Redact native text before storage or export.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::Digest;

pub const REDACTION_VERSION: u32 = 2;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("unsupported_redaction_version")]
struct UnsupportedRedactionVersion;

fn current_version(version: u32) -> Result<u32, UnsupportedRedactionVersion> {
    (version == REDACTION_VERSION).then_some(version).ok_or(UnsupportedRedactionVersion)
}

fn deserialize_version<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let version = u32::deserialize(deserializer)?;
    current_version(version).map_err(serde::de::Error::custom)
}

pub fn digest(bytes: &[u8]) -> String {
    Digest::sha256(bytes).into_string()
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(rename_all = "kebab-case")]
pub enum PayloadUnavailable {
    Missing,
    Restricted,
    Encrypted,
    Oversized,
    RedactionFailed,
    NotCollected,
    SourceUnavailable,
    /// Too long to be saved again with a finding or an incident. The original row that it links has the full text.
    KeptInOriginal,
    /// The server was asked for it alone and didn't deliver it in time. It's asked again later.
    NotInTime,
    /// The server holds it back while a session changes an object that it uses, such as its procedure or a table.
    BeingChanged,
    /// The text that a session sent holds more than one statement, and nobody knows which of them it is.
    SeveralStatements,
    /// The session had ended or begun something else before anybody asked for its details, and nobody else's belong here.
    SessionMovedOn,
    /// The server may have refused it before it knew what each part means, so nobody can say which parts are values. An
    /// apostrophe that wasn't escaped is enough: in `'O'Brien'` half of the name stands where a table's name could be.
    NotUnderstood,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DefinitionPayload {
    Available {
        #[engine_owners(ignore = "opaque retained text from the enclosing record's admitted source")]
        text: String,
        sha256: Digest,
        #[serde(deserialize_with = "deserialize_version")]
        redaction_version: u32,
        /// Typed ingress fact derived from the original statement before option cut clauses run.
        /// `Some(bool)` on grammars that declare a statement recompile directive; `None` otherwise or for non-statements.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        recompile_on_execution: Option<bool>,
        /// Only the beginning of a long text, which filled the room of its source or of the case that it was saved with, or
        /// was too long to hide the values in all of it. So it can look like another query, and only an ID from the source
        /// says which one it is.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        #[ts(as = "Option<bool>", optional)]
        is_cut: bool,
    },
    Unavailable {
        reason: PayloadUnavailable,
    },
}

/// An ellipsis ends a text that somebody has cut. Masking has put one there already if the cut is within a value.
pub fn shown_text(text: &str, is_cut: bool) -> std::borrow::Cow<'_, str> {
    if is_cut && !text.ends_with('…') { format!("{text}…").into() } else { text.into() }
}

impl DefinitionPayload {
    #[cfg(not(culprit_browser_catalog))]
    pub fn detect_recompile_on_execution(raw: &str, grammar: &crate::GrammarProfile) -> Option<bool> {
        let directive = grammar.compilation_recheck_directive.as_ref()?;
        Some(
            crate::sql::single_statement_for_grammar(crate::sql::without_parameter_list(raw), grammar).is_ok()
                && crate::sql::has_compilation_directive(raw, grammar, directive),
        )
    }

    pub fn partition_bound_for_grammar(raw: &str, grammar: &crate::GrammarProfile) -> Self {
        Self::from_redacted_text(crate::sql::redact_partition_bound_for_grammar(raw, grammar))
    }
    /// Redact an observed statement using the admitted grammar of its capture.
    pub fn sql_with_grammar(raw: &str, grammar: &crate::GrammarProfile) -> Self {
        #[cfg(not(culprit_browser_catalog))]
        let recompile_on_execution = Self::detect_recompile_on_execution(raw, grammar);
        #[cfg(culprit_browser_catalog)]
        let recompile_on_execution = None;
        let shown = crate::sql::redact_long_sql(raw, grammar, &|_| false);
        Self::available(shown.text, recompile_on_execution).with_cut(shown.is_cut)
    }

    /// Redact an observed statement of which the source may have kept only the beginning.
    pub fn kept_sql_with_grammar(raw: &str, is_cut: bool, grammar: &crate::GrammarProfile) -> Self {
        if !is_cut {
            return Self::sql_with_grammar(raw, grammar);
        }
        Self::available(crate::sql::redact_sql_beginning(raw, grammar), None).with_cut(true)
    }

    /// Re-redact an existing SQL payload idempotently while preserving an already-derived ingress fact.
    pub fn redact_for_grammar(&mut self, grammar: &crate::GrammarProfile) {
        if let Self::Available { text, sha256, redaction_version, recompile_on_execution, is_cut } = self {
            if current_version(*redaction_version).is_err() {
                *self = Self::Unavailable { reason: PayloadUnavailable::RedactionFailed };
                return;
            }
            // The fact is derived once, from the raw statement at ingress. Re-redaction never
            // reads `text`: an unknown fact stays unknown, and a grammar with no directive clears it.
            if grammar.compilation_recheck_directive.is_none() {
                *recompile_on_execution = None;
            }
            let shown = crate::sql::redact_long_sql(text, grammar, &|_| false);
            *is_cut |= shown.is_cut;
            *text = shown.text;
            *sha256 = Digest::sha256(text.as_bytes());
        }
    }

    pub fn clone_redacted_for_grammar(&self, grammar: &crate::GrammarProfile) -> Self {
        let mut cloned = self.clone();
        cloned.redact_for_grammar(grammar);
        cloned
    }

    /// Redact a standalone SQL expression (predicate, check constraint, default, filter) using the admitted grammar.
    pub fn expression_with_grammar(raw: &str, grammar: &crate::GrammarProfile) -> Self {
        Self::from_redacted_text(crate::sql::redact_expression_for_grammar(raw, grammar))
    }

    /// Preserve original non-statement text for a private, live view. A valid digest
    /// establishes byte integrity only. Storage and export must still redact it.
    #[cfg(not(culprit_browser_catalog))]
    pub fn for_native_display(text: String) -> Self {
        Self::available(text, None)
    }

    pub fn from_redacted_text(text: String) -> Self {
        Self::available(text, None)
    }

    fn available(text: String, recompile_on_execution: Option<bool>) -> Self {
        Self::Available {
            sha256: Digest::sha256(text.as_bytes()),
            text,
            redaction_version: REDACTION_VERSION,
            recompile_on_execution,
            is_cut: false,
        }
    }

    /// Says that the source had no room for the whole text. A missing text stays what it is, and so does one that is already
    /// cut.
    pub fn with_cut(mut self, cut: bool) -> Self {
        if let Self::Available { is_cut, .. } = &mut self {
            *is_cut |= cut;
        }
        self
    }

    /// Keeps the beginning of a longer text, and says so.
    pub fn cut_to(&mut self, most: usize) {
        if let Self::Available { text, sha256, is_cut, .. } = self
            && text.len() > most
        {
            text.truncate(text.floor_char_boundary(most));
            *sha256 = Digest::sha256(text.as_bytes());
            *is_cut = true;
        }
    }

    pub fn is_cut(&self) -> bool {
        matches!(self, Self::Available { is_cut: true, .. })
    }

    /// The text for a comparison with other statements. A cut one could be the beginning of several.
    pub fn whole_text(&self) -> Option<&str> {
        match self {
            Self::Available { text, is_cut: false, .. } => Some(text),
            _ => None,
        }
    }

    /// The text for a reader, who sees where the source has cut it.
    pub fn shown_text(&self) -> Option<std::borrow::Cow<'_, str>> {
        match self {
            Self::Available { text, is_cut, .. } => Some(shown_text(text, *is_cut)),
            Self::Unavailable { .. } => None,
        }
    }

    /// The digest of the text without its values, so it is the same for every run of a statement.
    pub fn digest(&self) -> Option<&Digest> {
        match self {
            Self::Available { sha256, .. } => Some(sha256),
            Self::Unavailable { .. } => None,
        }
    }

    pub fn recompile_on_execution(&self) -> Option<bool> {
        match self {
            Self::Available { recompile_on_execution, .. } => *recompile_on_execution,
            Self::Unavailable { .. } => None,
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Available { text, sha256, redaction_version, .. } => {
                current_version(*redaction_version).is_ok() && *sha256 == Digest::sha256(text.as_bytes())
            }
            Self::Unavailable { .. } => true,
        }
    }
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::{DefinitionPayload, REDACTION_VERSION};
    use serde_json::json;

    #[test]
    fn a_cut_text_says_so_wherever_it_goes() {
        let whole = DefinitionPayload::from_redacted_text("SELECT total FROM invo".into());
        assert!(!whole.is_cut());
        assert!(!serde_json::to_string(&whole).unwrap().contains("is_cut"));
        let cut = whole.clone().with_cut(true);
        assert!(cut.is_cut() && cut.is_valid());
        assert_ne!(cut, whole, "the same words of a whole statement are another one");
        assert_eq!(serde_json::from_str::<DefinitionPayload>(&serde_json::to_string(&cut).unwrap()).unwrap(), cut);
        assert_eq!(cut.clone().with_cut(false), cut, "nothing brings back what is missing");

        let missing = DefinitionPayload::Unavailable { reason: super::PayloadUnavailable::Oversized };
        assert_eq!(missing.clone().with_cut(true), missing);
        assert!(!missing.is_cut());

        let seen = |payload: &DefinitionPayload| {
            (payload.whole_text().map(str::to_owned), payload.shown_text().map(|text| text.into_owned()))
        };
        let text = "SELECT total FROM invo".to_owned();
        assert_eq!(seen(&whole), (Some(text.clone()), Some(text.clone())));
        assert_eq!(seen(&cut), (None, Some(format!("{text}…"))));
        assert_eq!(seen(&missing), (None, None));

        let within_a_value = DefinitionPayload::from_redacted_text("SELECT … WHERE name = …".into()).with_cut(true);
        assert_eq!(within_a_value.shown_text().unwrap(), "SELECT … WHERE name = …", "one mark is enough");
    }

    #[test]
    fn only_a_longer_text_loses_its_end() {
        let whole = DefinitionPayload::from_redacted_text("SELECT größe".into());
        for most in [14, 15] {
            let mut kept = whole.clone();
            kept.cut_to(most);
            assert_eq!(kept, whole, "{most} bytes are enough");
        }
        // The ß takes the bytes 11 and 12, so a cut inside it leaves it out.
        for (most, left) in [(13, "SELECT größ"), (12, "SELECT grö")] {
            let mut cut = whole.clone();
            cut.cut_to(most);
            assert_eq!(cut, DefinitionPayload::from_redacted_text(left.into()).with_cut(true));
            assert!(cut.is_valid());
        }
    }

    #[test]
    fn only_the_current_redactor_can_author_a_saved_definition() {
        assert_eq!(REDACTION_VERSION, 2);
        let payload = DefinitionPayload::from_redacted_text("SELECT ?".into());
        let mut wire = serde_json::to_value(&payload).unwrap();
        assert_eq!(wire["redaction_version"], 2);
        assert_eq!(serde_json::from_value::<DefinitionPayload>(wire.clone()).unwrap(), payload);
        for version in [0, 1, 3, u32::MAX] {
            assert_eq!(super::current_version(version), Err(super::UnsupportedRedactionVersion));
            wire["redaction_version"] = json!(version);
            let error = serde_json::from_value::<DefinitionPayload>(wire.clone()).unwrap_err();
            assert!(!error.to_string().contains("SELECT"));
        }
        wire.as_object_mut().unwrap().remove("redaction_version");
        assert!(serde_json::from_value::<DefinitionPayload>(wire).is_err());
    }
}
