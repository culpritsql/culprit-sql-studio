//! How SQL Server names texts and plans.
//!
//! Microsoft doesn't document what is in a handle. Measured on SQL Server 2022: the `sql_handle` of a batch, the handle of
//! a single statement and Query Store's handles of batches contain the whole MD5 of the text with its values, also for a
//! statement in a procedure. A `plan_handle` contains 32 bits of a hash of it, which is enough to test some thousand
//! guesses. Only the `sql_handle` of a procedure, a function or a trigger has nothing of the text: it's made of the
//! database, the object and the time of its last change.
use culprit_model::{NativeIdentity, NativeValue, OriginalName};
use serde::{Deserialize, Serialize, Serializer};
use ts_rs::TS;

/// The first byte of a `sql_handle` says what the text is.
const MODULE: &str = "03";
const BATCH: &str = "02";
/// What everybody may know of a text whose handle is withheld.
const A_BATCH: &str = "batch";
const A_TEXT: &str = "text";
/// How SQL Server begins a binary literal.
const LITERAL: &str = "0x";
const MAX_HEX_DIGITS: usize = 128;

/// Any handle of a text, a statement, a batch or a plan, as the server writes it: with or without `0x`. A reader without the
/// originals gets the one of a module and the zeros that stand for no text, and another name in its place for all others.
/// Every column with a handle has this type, so that a new one can't show it by accident.
///
/// Somebody can open a copy that such a reader saved. So a withheld handle is valid wherever a handle is. It names an entry
/// that isn't a module, and nothing else is known of it.
#[derive(Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(transparent)]
#[ts(export, type = "string")]
pub struct Handle(OriginalName);

impl Handle {
    pub fn new(handle: impl Into<String>) -> Self {
        Self(OriginalName::new(handle))
    }

    /// For the server that gave the handle. Never for a text that somebody reads. `None` if a copy withheld it.
    pub fn for_the_server(&self) -> Option<&str> {
        self.0.for_the_server()
    }

    fn digits(&self) -> Option<&str> {
        self.for_the_server().map(|handle| handle.strip_prefix(LITERAL).unwrap_or(handle))
    }

    /// Whole bytes in hexadecimal digits, not longer than a server's own ones.
    pub fn is_valid(&self) -> bool {
        self.digits().is_none_or(|digits| {
            !digits.is_empty()
                && digits.len() <= MAX_HEX_DIGITS
                && digits.len().is_multiple_of(2)
                && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
        })
    }

    /// SQL Server reads it as a binary literal. A copy doesn't say how a withheld one was written.
    pub fn is_literal(&self) -> bool {
        self.is_valid() && self.for_the_server().is_none_or(|handle| handle.starts_with(LITERAL))
    }

    /// The digits alone, as an identity has them. A copy doesn't say how a withheld one was written.
    pub fn is_bare(&self) -> bool {
        self.is_valid() && self.for_the_server().is_none_or(|handle| !handle.starts_with(LITERAL))
    }

    /// The server writes zeros where it has no text and no plan.
    pub fn names_an_entry(&self) -> bool {
        self.is_valid() && !self.is_only_zeros()
    }

    fn is_only_zeros(&self) -> bool {
        self.digits().is_some_and(|digits| digits.bytes().all(|digit| digit == b'0'))
    }

    /// Whether every reader may see it.
    pub fn is_of_a_module(&self) -> bool {
        self.digits().is_some_and(|digits| digits.starts_with(MODULE))
    }

    /// What every reader gets of it.
    fn shown(&self) -> Option<&str> {
        self.for_the_server().filter(|_| self.is_of_a_module() || self.is_only_zeros())
    }

    /// A withheld one is the same only as itself in the same copy.
    pub fn is_same(&self, other: &Self) -> bool {
        self.canonical() == other.canonical()
    }

    /// With `0x` and small letters, so that two spellings of the same handle are equal.
    pub fn canonical(&self) -> Self {
        self.digits()
            .map_or_else(|| self.clone(), |digits| Self::new(format!("{LITERAL}{}", digits.to_ascii_lowercase())))
    }

    /// The handle that [`Self::identity`] made this identity of. An engine adds qualifiers of its own.
    pub fn of(identity: &NativeIdentity, source: &str) -> Option<Self> {
        let handle = match &identity.original {
            Some(original) => Self(original.clone()),
            None => Self::new(identity.id.clone()),
        };
        let made = handle.identity(source);
        // The identity in a copy says what the text is, and the handle doesn't.
        let is_kind = made.id == identity.id || handle.digits().is_none() && identity.id == A_BATCH;
        let is_from_there = made.qualifiers.iter().all(|(name, value)| identity.qualifiers.get(name) == Some(value));
        (handle.names_an_entry() && is_kind && made.original == identity.original && is_from_there).then_some(handle)
    }

    /// A statement or a text goes by its handle. `source` is the column that has it.
    pub fn identity(&self, source: &str) -> NativeIdentity {
        let name = match self.digits().map(str::to_ascii_uppercase) {
            Some(digits) if digits.starts_with(MODULE) => NativeIdentity::new(digits),
            Some(digits) if digits.starts_with(BATCH) => NativeIdentity::withheld(A_BATCH, digits),
            Some(digits) => NativeIdentity::withheld(A_TEXT, digits),
            None => NativeIdentity { original: Some(self.0.clone()), ..NativeIdentity::new(A_TEXT) },
        };
        name.qualified("native_object", source)
    }
}

/// Whether every reader may know that this identity of a handle is a batch.
pub fn is_batch(identity: &NativeIdentity) -> bool {
    identity.original.is_some() && identity.id == A_BATCH
}

/// For a column in a free map.
impl From<Handle> for NativeValue {
    fn from(handle: Handle) -> Self {
        match handle.shown() {
            Some(shown) => Self::Shown(shown.into()),
            None => Self::Withheld { original: handle.0 },
        }
    }
}

/// From such a column.
impl From<&NativeValue> for Handle {
    fn from(value: &NativeValue) -> Self {
        match value {
            NativeValue::Shown(shown) => Self::new(shown.clone()),
            NativeValue::Withheld { original } => Self(original.clone()),
        }
    }
}

impl Serialize for Handle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.shown() {
            Some(shown) => serializer.serialize_str(shown),
            None => self.0.serialize(serializer),
        }
    }
}

impl From<&str> for Handle {
    fn from(handle: &str) -> Self {
        Self::new(handle)
    }
}

impl From<String> for Handle {
    fn from(handle: String) -> Self {
        Self::new(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{SavedCopy, advice_sql::for_any_reader};

    const OF_A_BATCH: &str = "0x02000000e1b69f2dda68b4a21c5806cffd241a74669c8d3a";
    const OF_A_PROCEDURE: &str = "0x030023007c46a5371ec9c7002cb5000001000000";

    /// The two numbers are the same view of `sys.objects` with another object. SQL Server gave these handles.
    #[test]
    fn a_reader_gets_the_handle_of_a_module_and_no_other() {
        let of_the_statement = "0x09004aa5f502c60fc0902837c3f8f2cc8d73";
        let of_the_plan = "0x06002300e1b69f2d";
        let all = [OF_A_BATCH, OF_A_PROCEDURE, of_the_statement, of_the_plan].map(Handle::from);
        let shown = for_any_reader(|| serde_json::to_string(&all).unwrap());
        assert_eq!(shown, format!(r#"["withheld-1","{OF_A_PROCEDURE}","withheld-2","withheld-3"]"#));
        let stored: [Handle; 4] = serde_json::from_str(&serde_json::to_string(&all).unwrap()).unwrap();
        assert_eq!(stored, all);
    }

    #[test]
    fn an_identity_says_what_the_text_is_and_keeps_its_handle_for_the_server() {
        let source = "sys.dm_exec_requests.sql_handle";
        let batch = Handle::from(OF_A_BATCH).identity(source);
        assert_eq!(batch.id, "batch");
        assert_eq!(batch.for_the_server(), Some(&*OF_A_BATCH[2..].to_ascii_uppercase()));
        let shown = for_any_reader(|| serde_json::to_string(&batch).unwrap()).to_ascii_lowercase();
        assert!(!shown.contains(&OF_A_BATCH[2..12]), "{shown}");
        let procedure = Handle::from(OF_A_PROCEDURE).identity(source);
        assert_eq!((procedure.id.as_str(), &procedure.original), (&*OF_A_PROCEDURE[2..].to_ascii_uppercase(), &None));
        assert_ne!(batch, Handle::from("0x02").identity(source), "two batches are never the same");

        let of = |identity: &NativeIdentity| Handle::of(identity, source);
        assert!(of(&batch).unwrap().is_same(&OF_A_BATCH.into()));
        assert!(of(&batch.clone().qualified("database_id", "7")).is_some());
        assert_eq!(Handle::of(&batch, "sys.dm_exec_requests.plan_handle"), None);
        let shown_to_everybody = NativeIdentity::new(batch.to_compare()).qualified("native_object", source);
        assert_eq!(of(&shown_to_everybody), None);
    }

    #[test]
    fn only_a_batch_handle_carries_the_batch_kind_into_a_shared_copy() {
        let source = "sys.dm_exec_requests.sql_handle";
        let batch = Handle::from(OF_A_BATCH).identity(source);
        let shared = for_any_reader(|| serde_json::to_string(&batch).unwrap());
        let copy: NativeIdentity = serde_json::from_str(&shared).unwrap();
        assert!(is_batch(&batch));
        assert!(is_batch(&copy));
        assert_eq!(copy.for_the_server(), None);
        assert!(!is_batch(&NativeIdentity::new("batch").qualified("native_object", source)));
        assert!(!is_batch(&Handle::from("0x09004aa5").identity(source)));
        assert!(!is_batch(&Handle::from(OF_A_PROCEDURE).identity(source)));
    }

    #[test]
    fn a_handle_is_whole_bytes_in_hex_and_names_an_entry_unless_it_is_only_zeros() {
        let longest = format!("0x{}", "aF".repeat(64));
        for handle in ["0x01", "02", "0x020000009c", longest.as_str()] {
            let handle = Handle::from(handle);
            assert!(handle.is_valid() && handle.names_an_entry(), "{handle:?}");
            let is_bare = handle.for_the_server() == Some("02");
            assert_eq!((handle.is_literal(), handle.is_bare()), (!is_bare, is_bare));
        }
        for zeros in ["0x00", "0000"] {
            let handle = Handle::from(zeros);
            assert!(handle.is_valid() && !handle.names_an_entry(), "{zeros}");
        }
        let too_long = format!("{longest}01");
        for wrong in ["", "0x", "0x1", "0x012", "0x0g", "0X01", " 0x01", "0x01 0", too_long.as_str()] {
            assert!(!Handle::from(wrong).is_valid() && !Handle::from(wrong).names_an_entry(), "{wrong}");
        }
        assert!(Handle::from("0xAB").is_same(&"ab".into()) && !Handle::from("0xAB").is_same(&"0xAC".into()));
        assert_eq!(Handle::from("AB").canonical(), "0xab".into());
    }

    /// What somebody has who opens the copy of a reader without the originals.
    fn opened<T: for<'de> Deserialize<'de>>(answer: &impl Serialize) -> T {
        let copy = for_any_reader(|| serde_json::to_string(answer).unwrap());
        SavedCopy::of(copy.as_bytes()).read(|| serde_json::from_str(&copy).unwrap())
    }

    #[test]
    fn an_opened_copy_still_says_which_statement_belongs_to_which_text_and_has_nothing_to_ask_the_server_for() {
        let source = "sys.dm_exec_requests.sql_handle";
        let (batch, plan) = (Handle::from(OF_A_BATCH), Handle::from("0x06002300e1b69f2d"));
        let row = (batch.clone(), plan, batch.identity(source), Handle::from(OF_A_PROCEDURE));
        let (batch, plan, identity, procedure): (Handle, Handle, NativeIdentity, Handle) = opened(&row);
        for handle in [&batch, &plan] {
            assert!(handle.is_valid() && handle.names_an_entry() && handle.is_literal() && handle.is_bare());
            assert_eq!((handle.for_the_server(), handle.is_of_a_module()), (None, false));
        }
        assert_eq!((identity.id.as_str(), identity.for_the_server()), ("batch", None));
        let named = Handle::of(&identity, source).unwrap();
        assert!(named.is_same(&batch) && named.canonical() == batch.canonical() && !named.is_same(&plan));
        assert_eq!(Handle::of(&identity, "sys.dm_exec_requests.plan_handle"), None);
        assert_eq!(Handle::of(&NativeIdentity { id: "table".into(), ..identity }, source), None);
        assert_eq!(procedure.for_the_server(), Some(OF_A_PROCEDURE), "everybody may see it");
    }

    #[test]
    fn two_copies_have_no_withheld_handle_in_common() {
        // Two files with the same bytes would be the same copy. Copies of two servers never are.
        let of_server = |server: &str, handle: &str| opened::<(String, Handle)>(&(server, Handle::from(handle))).1;
        let (one, two) = (of_server("one", OF_A_BATCH), of_server("two", "0x02000000ffb69f2d"));
        assert!(!one.is_same(&two) && !one.is_same(&OF_A_BATCH.into()));
        assert!(one.is_same(&of_server("one", OF_A_BATCH)), "the same copy, opened twice");
    }

    #[test]
    fn a_reader_sees_that_a_plan_is_missing() {
        let zeros = Handle::from("0x0000");
        assert_eq!(for_any_reader(|| serde_json::to_string(&zeros).unwrap()), r#""0x0000""#);
        assert!(!opened::<Handle>(&zeros).names_an_entry());
    }
}
