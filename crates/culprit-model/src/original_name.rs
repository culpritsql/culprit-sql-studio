//! A name that would tell a reader something the reader doesn't see.

use crate::advice_sql::withheld_number;
use serde::{Deserialize, Serialize, Serializer};
use ts_rs::TS;

/// How a server names a text by what is in it, such as a handle that is made of the text's MD5. The text can have a value
/// that a reader without the originals doesn't get, and with this name somebody could try values until one fits. So such a
/// reader gets `withheld-1`, `withheld-2` and so on in its place. Within one answer, the same number stands for the same
/// name. In another answer it can stand for another one.
///
/// A [`Digest`](crate::Digest) of an original is an [`OriginalDigest`](crate::OriginalDigest): it proves what was read, and
/// nobody has to tell two of them apart. Without a reader, the name is being stored or compared, and it's written whole. It
/// has no `Display`: a text for a reader can't have it by accident.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[ts(type = "string")]
pub struct OriginalName(String);

impl OriginalName {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// For the server that gave the name, and for a comparison with another one. Never for a text that somebody reads.
    pub fn for_the_server(&self) -> &str {
        &self.0
    }

    pub fn is_valid(&self) -> bool {
        crate::ids::valid_evidence_key(&self.0)
    }
}

impl Serialize for OriginalName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match withheld_number(&self.0) {
            Some(number) => serializer.collect_str(&format_args!("withheld-{number}")),
            None => self.0.serialize(serializer),
        }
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

    /// As the server wrote it. Never for a text that somebody reads.
    pub fn for_the_server(&self) -> &str {
        match self {
            Self::Shown(value) => value,
            Self::Withheld { original } => original.for_the_server(),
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

    #[test]
    fn a_column_that_covers_a_value_is_withheld_and_stored_whole() {
        let row = [NativeValue::from("7"), NativeValue::Withheld { original: OriginalName::new("02AB") }];
        let stored = serde_json::to_string(&row).unwrap();
        assert_eq!(serde_json::from_str::<[NativeValue; 2]>(&stored).unwrap(), row);
        assert_eq!(row.each_ref().map(NativeValue::for_the_server), ["7", "02AB"]);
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
}
