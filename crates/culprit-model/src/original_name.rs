//! A name that would tell a reader something the reader doesn't see.

use crate::{Digest, advice_sql::withheld_number};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::cell::Cell;
use std::hash::{BuildHasher, RandomState};
use ts_rs::TS;

/// How a server names a text by what is in it, such as a handle that is made of the text's MD5. The text can have a value
/// that a reader without the originals doesn't get, and with this name somebody could try values until one fits. So such a
/// reader gets `withheld-1`, `withheld-2` and so on in its place. Within one answer, the same number stands for the same
/// name. In another answer it can stand for another one.
///
/// Such an answer can be saved, and somebody else opens the copy. The names in it are valid and tell the texts of this copy
/// apart. But nothing can be looked up with them, and none is equal to a name of another copy, not even with the same
/// number. [`SavedCopy`] says which copy it is.
///
/// A [`Digest`](crate::Digest) of an original is an [`OriginalDigest`](crate::OriginalDigest): it proves what was read, and
/// nobody has to tell two of them apart. Without a reader, the name is being stored or compared, and it's written whole. It
/// has no `Display`: a text for a reader can't have it by accident.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[ts(type = "string")]
pub struct OriginalName(Name);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
enum Name {
    Known(String),
    /// `withheld-1@0123456789abcdef`: its number, and the copy in which it has this number.
    Withheld(String),
}

const WITHHELD: &str = "withheld-";

thread_local! {
    static COPY: Cell<Option<u64>> = const { Cell::new(None) };
}

/// A file that somebody saved, as far as its withheld names go. They are names of this file: opened twice, it has the same
/// ones. A name that is read outside of [`Self::read`] is different from all others, so that nobody takes two for the same
/// by accident.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SavedCopy(u64);

impl SavedCopy {
    pub fn of(content: &[u8]) -> Self {
        let digest = Digest::sha256(content).into_string();
        let digits = digest.bytes().take(16).filter_map(|digit| char::from(digit).to_digit(16));
        Self(digits.fold(0, |copy, digit| copy << 4 | u64::from(digit)))
    }

    /// What `read` reads is from this file.
    pub fn read<R>(self, read: impl FnOnce() -> R) -> R {
        struct Outer(Option<u64>);
        impl Drop for Outer {
            fn drop(&mut self) {
                COPY.set(self.0);
            }
        }
        let _outer = Outer(COPY.replace(Some(self.0)));
        read()
    }
}

/// A copy of its own for a name of which nobody said where it's from. The next process can read this name from a store, so
/// it isn't a number that every process counts from the start.
fn unknown_copy() -> u64 {
    RandomState::new().hash_one(WITHHELD)
}

impl OriginalName {
    pub fn new(name: impl Into<String>) -> Self {
        Self(Name::Known(name.into()))
    }

    /// For the server that gave the name. Never for a text that somebody reads. `None` if this was read from a copy that
    /// withheld it: nothing can be looked up with it.
    pub fn for_the_server(&self) -> Option<&str> {
        match &self.0 {
            Name::Known(name) => Some(name),
            Name::Withheld(_) => None,
        }
    }

    /// Only to say whether two names are the same. A withheld one is the same only within its copy.
    pub fn to_compare(&self) -> &str {
        match &self.0 {
            Name::Known(name) | Name::Withheld(name) => name,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.for_the_server().is_none_or(crate::ids::valid_evidence_key)
    }

    /// `None` if a withheld name isn't written like this.
    fn withheld(text: &str) -> Option<Self> {
        let rest = text.strip_prefix(WITHHELD)?;
        let (number, copy) = match rest.split_once('@') {
            Some((number, copy)) => (number, Some(u64::from_str_radix(copy, 16).ok()?)),
            None => (rest, COPY.get()),
        };
        let number = number.parse::<u32>().ok().filter(|number| *number > 0)?;
        let copy = copy.unwrap_or_else(unknown_copy);
        Some(Self(Name::Withheld(format!("{WITHHELD}{number}@{copy:016x}"))))
    }
}

/// A server writes the same bytes with or without `0x`, and in capital or small letters. One of its views does it like
/// this and the next one like that, and a reader has to see that both name the same text.
fn spelled_one_way(name: &str) -> Cow<'_, str> {
    let digits = name.strip_prefix("0x").unwrap_or(name);
    let is_whole_bytes = digits.len().is_multiple_of(2) && digits.bytes().all(|digit| digit.is_ascii_hexdigit());
    if is_whole_bytes { digits.to_ascii_uppercase().into() } else { name.into() }
}

/// A store gets the name as the server wrote it.
impl Serialize for OriginalName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match withheld_number(&spelled_one_way(self.to_compare())) {
            Some(number) => serializer.collect_str(&format_args!("{WITHHELD}{number}")),
            None => serializer.serialize_str(self.to_compare()),
        }
    }
}

impl<'de> Deserialize<'de> for OriginalName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Ok(Self::withheld(&text).unwrap_or_else(|| Self::new(text)))
    }
}

/// What a server says about something in columns that differ from engine to engine. Most of it everybody may read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(untagged)]
pub enum NativeValue {
    Shown(String),
    /// It covers a value of a text.
    Withheld {
        original: OriginalName,
    },
}

impl NativeValue {
    /// What every reader gets of it.
    pub fn shown(&self) -> Option<&str> {
        match self {
            Self::Shown(value) => Some(value),
            Self::Withheld { .. } => None,
        }
    }

    pub fn shown_mut(&mut self) -> Option<&mut String> {
        match self {
            Self::Shown(value) => Some(value),
            Self::Withheld { .. } => None,
        }
    }

    /// As the server wrote it. Never for a text that somebody reads. `None` if a copy withheld it.
    pub fn for_the_server(&self) -> Option<&str> {
        match self {
            Self::Shown(value) => Some(value),
            Self::Withheld { original } => original.for_the_server(),
        }
    }

    /// Only to say whether two are the same, like [`OriginalName::to_compare`].
    pub fn to_compare(&self) -> &str {
        match self {
            Self::Shown(value) => value,
            Self::Withheld { original } => original.to_compare(),
        }
    }
}

impl From<&str> for NativeValue {
    fn from(value: &str) -> Self {
        Self::Shown(value.into())
    }
}

impl From<String> for NativeValue {
    fn from(value: String) -> Self {
        Self::Shown(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advice_sql::{for_any_reader, for_the_store, with_disclosure};
    use crate::{AdviceDisclosure, Digest};

    fn written(names: &[&str]) -> String {
        serde_json::to_string(&names.iter().map(|name| OriginalName::new(*name)).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn one_answer_tells_its_withheld_names_apart_and_says_nothing_else_about_them() {
        let names = ["02AB", "02CD", "02AB"];
        assert_eq!(written(&names), r#"["02AB","02CD","02AB"]"#);
        let shown = r#"["withheld-1","withheld-2","withheld-1"]"#;
        assert_eq!(for_any_reader(|| written(&names)), shown);
        assert_eq!(for_any_reader(|| written(&["02EF", "02AB"])), r#"["withheld-1","withheld-2"]"#, "another answer");
        assert_eq!(for_any_reader(|| for_the_store(|| written(&names))), written(&names));
        assert_eq!(with_disclosure(AdviceDisclosure::Granted, || written(&names)), written(&names));
        let in_parts = for_any_reader(|| {
            let first = written(&["02AB", "02CD"]);
            (first, with_disclosure(AdviceDisclosure::Redacted, || written(&["02CD"])))
        });
        assert_eq!(in_parts, (r#"["withheld-1","withheld-2"]"#.into(), r#"["withheld-2"]"#.into()));
    }

    /// A finding names its row by such columns, and the row is only found if both have the same number.
    #[test]
    fn two_spellings_of_the_same_bytes_have_one_number_in_a_column_too() {
        let column = NativeValue::Withheld { original: OriginalName::new("0x02ab") };
        let row = (column, OriginalName::new("02AB"), ["0x02AC", "02A", "0x02A"].map(OriginalName::new));
        let shown = for_any_reader(|| serde_json::to_string(&row).unwrap());
        assert_eq!(shown, r#"[{"original":"withheld-1"},"withheld-1",["withheld-2","withheld-3","withheld-4"]]"#);
        assert_eq!(written(&["0x02ab", "02AB"]), r#"["0x02ab","02AB"]"#, "a store gets them as they are");
    }

    #[test]
    fn a_column_that_covers_a_value_is_withheld_and_stored_whole() {
        let row = [NativeValue::from("7"), NativeValue::Withheld { original: OriginalName::new("02AB") }];
        let stored = serde_json::to_string(&row).unwrap();
        assert_eq!(serde_json::from_str::<[NativeValue; 2]>(&stored).unwrap(), row);
        assert_eq!(row.each_ref().map(NativeValue::for_the_server), [Some("7"), Some("02AB")]);
        assert_eq!(row.each_ref().map(NativeValue::shown), [Some("7"), None]);
        let read = for_any_reader(|| serde_json::to_string(&row).unwrap());
        assert_eq!(read, r#"["7",{"original":"withheld-1"}]"#);
    }

    #[test]
    fn an_id_is_the_same_whatever_the_withheld_name_is() {
        let of = |name: &str| ("request", OriginalName::new(name));
        let id = for_any_reader(|| {
            written(&["02EF"]);
            Digest::id(&of("02AB")).unwrap()
        });
        assert_eq!(id, Digest::id(&of("02CD")).unwrap());
        assert_ne!(Digest::json(&of("02AB")).unwrap(), Digest::json(&of("02CD")).unwrap());
    }

    fn opened(copy: &str) -> Vec<OriginalName> {
        SavedCopy::of(copy.as_bytes()).read(|| serde_json::from_str(copy).unwrap())
    }

    #[test]
    fn a_copy_tells_its_own_names_apart_and_shares_none_with_another_copy() {
        let copy = for_any_reader(|| written(&["02AB", "02CD", "02AB"]));
        let names = opened(&copy);
        assert_eq!(names[0], names[2]);
        assert_ne!(names[0], names[1]);
        assert_eq!(names, opened(&copy), "the same copy");
        assert!(names.iter().all(|name| name.is_valid() && name.for_the_server().is_none()));
        let another = opened(&for_any_reader(|| written(&["02EF"])));
        assert!(!names.contains(&another[0]), "both copies call one of their texts withheld-1");
    }

    #[test]
    fn a_withheld_name_that_nobody_says_the_copy_of_is_different_from_all_others() {
        let [one, two]: [OriginalName; 2] = serde_json::from_str(r#"["withheld-1","withheld-1"]"#).unwrap();
        assert_ne!(one, two);
        let copy = SavedCopy::of(b"copy");
        let inner = copy.read(|| {
            opened(r#"["withheld-1"]"#);
            serde_json::from_str::<OriginalName>(r#""withheld-1""#).unwrap()
        });
        assert_eq!(inner, copy.read(|| serde_json::from_str(r#""withheld-1""#).unwrap()));
    }

    #[test]
    fn a_withheld_name_stays_the_same_in_a_store_and_gets_another_number_in_the_next_answer() {
        let one = opened(&for_any_reader(|| written(&["02AB"]))).remove(0);
        let two = opened(&for_any_reader(|| written(&["02AB", "02CD"]))).remove(0);
        let names = [two, one];
        let stored = serde_json::to_string(&names).unwrap();
        assert_eq!(serde_json::from_str::<[OriginalName; 2]>(&stored).unwrap(), names);
        assert_eq!(for_any_reader(|| serde_json::to_string(&names).unwrap()), r#"["withheld-1","withheld-2"]"#);
    }

    #[test]
    fn a_server_can_give_every_name_that_only_begins_like_a_withheld_one() {
        for name in ["withheld", "withheld-", "withheld-0", "withheld-x", "withheld-1@", "withheld-1@x", "02AB"] {
            assert_eq!(serde_json::from_value::<OriginalName>(name.into()).unwrap(), OriginalName::new(name));
        }
    }
}
