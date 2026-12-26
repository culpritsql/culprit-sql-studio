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
const MAX_HEX_DIGITS: usize = 128;

/// Any handle of a text, a statement, a batch or a plan, as the server writes it: with or without `0x`. A reader without the
/// originals gets the one of a module, and another one in its place for all others. Every column with a handle has this
/// type, so that a new one can't show it by accident.
#[derive(Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(transparent)]
#[ts(export, type = "string")]
pub struct Handle(OriginalName);

impl Handle {
    pub fn new(handle: impl Into<String>) -> Self {
        Self(OriginalName::new(handle))
    }

    /// For the server that gave the handle. Never for a text that somebody reads.
    pub fn for_the_server(&self) -> &str {
        self.0.for_the_server()
    }

    fn digits(&self) -> &str {
        let handle = self.for_the_server();
        handle.strip_prefix("0x").unwrap_or(handle)
    }

    /// Whole bytes in hexadecimal digits, not longer than a server's own ones.
    pub fn is_valid(&self) -> bool {
        let digits = self.digits();
        !digits.is_empty()
            && digits.len() <= MAX_HEX_DIGITS
            && digits.len().is_multiple_of(2)
            && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
    }

    /// SQL Server reads it as a binary literal.
    pub fn is_literal(&self) -> bool {
        self.for_the_server().starts_with("0x") && self.is_valid()
    }

    /// The server writes zeros where it has no text and no plan.
    pub fn names_an_entry(&self) -> bool {
        self.is_valid() && self.digits().bytes().any(|digit| digit != b'0')
    }

    /// Whether every reader may see it.
    pub fn is_of_a_module(&self) -> bool {
        self.digits().starts_with(MODULE)
    }

    pub fn is_same(&self, other: &Self) -> bool {
        self.digits().eq_ignore_ascii_case(other.digits())
    }

    /// With `0x` and small letters, so that two spellings of the same handle are equal.
    pub fn canonical(&self) -> Self {
        Self::new(format!("0x{}", self.digits().to_ascii_lowercase()))
    }

    /// The handle that [`Self::identity`] made this identity of. An engine adds qualifiers of its own.
    pub fn of(identity: &NativeIdentity, source: &str) -> Option<Self> {
        let handle = Self::new(identity.for_the_server());
        let made = handle.identity(source);
        let is_whole = made.id == identity.id && made.original == identity.original;
        let is_from_there = made.qualifiers.iter().all(|(name, value)| identity.qualifiers.get(name) == Some(value));
        (handle.names_an_entry() && is_whole && is_from_there).then_some(handle)
    }

    /// A statement or a text goes by its handle. `source` is the column that has it.
    pub fn identity(&self, source: &str) -> NativeIdentity {
        let digits = self.digits().to_ascii_uppercase();
        let name = match digits.get(..2) {
            Some(MODULE) => NativeIdentity::new(digits),
            Some(BATCH) => NativeIdentity::withheld("batch", digits),
            _ => NativeIdentity::withheld("text", digits),
        };
        name.qualified("native_object", source)
    }
}

/// For a column in a free map.
impl From<Handle> for NativeValue {
    fn from(handle: Handle) -> Self {
        if handle.is_of_a_module() {
            Self::Shown(handle.for_the_server().into())
        } else {
            Self::Withheld { original: handle.0 }
        }
    }
}

impl Serialize for Handle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.is_of_a_module() { self.for_the_server().serialize(serializer) } else { self.0.serialize(serializer) }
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
    use culprit_model::advice_sql::for_any_reader;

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
        assert_eq!(batch.for_the_server(), OF_A_BATCH[2..].to_ascii_uppercase());
        let shown = for_any_reader(|| serde_json::to_string(&batch).unwrap()).to_ascii_lowercase();
        assert!(!shown.contains(&OF_A_BATCH[2..12]), "{shown}");
        let procedure = Handle::from(OF_A_PROCEDURE).identity(source);
        assert_eq!((procedure.id.as_str(), &procedure.original), (&*OF_A_PROCEDURE[2..].to_ascii_uppercase(), &None));
        assert_ne!(batch, Handle::from("0x02").identity(source), "two batches are never the same");

        let of = |identity: &NativeIdentity| Handle::of(identity, source);
        assert!(of(&batch).unwrap().is_same(&OF_A_BATCH.into()));
        assert!(of(&batch.clone().qualified("database_id", "7")).is_some());
        assert_eq!(Handle::of(&batch, "sys.dm_exec_requests.plan_handle"), None);
        let shown_to_everybody = NativeIdentity::new(batch.for_the_server()).qualified("native_object", source);
        assert_eq!(of(&shown_to_everybody), None);
    }

    #[test]
    fn a_handle_is_whole_bytes_in_hex_and_names_an_entry_unless_it_is_only_zeros() {
        let longest = format!("0x{}", "aF".repeat(64));
        for handle in ["0x01", "02", "0x020000009c", longest.as_str()] {
            let handle = Handle::from(handle);
            assert!(handle.is_valid() && handle.names_an_entry(), "{handle:?}");
            assert_eq!(handle.is_literal(), handle.for_the_server() != "02");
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
}
