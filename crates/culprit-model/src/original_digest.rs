//! A digest that would tell a reader something the reader doesn't see.

use crate::{AdviceDisclosure, Digest, advice_sql::active_presentation_disclosure, valid_digest};
use serde::{Deserialize, Serialize, Serializer};
use ts_rs::TS;

/// Stands in place of a digest, so that nobody takes the digest for missing.
const WITHHELD: &str = "withheld";

/// The digest of an original: a row, a capture, a text with its values, or anything that covers the digest of one. What
/// a reader without the originals sees of it can lack a value, such as the hash in the name of a lock. With the digest,
/// somebody could try values until one fits, so such a reader gets [`WITHHELD`] in its place.
///
/// Without a reader, the digest is being stored or checked, and it's written whole. It has no `Display`: a text for a
/// reader can't have it by accident.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[ts(type = "string")]
pub struct OriginalDigest(String);

impl OriginalDigest {
    /// What a reader without the originals knows of any digest.
    pub fn withheld() -> Self {
        Self(WITHHELD.into())
    }

    pub fn is_withheld(&self) -> bool {
        self.0 == WITHHELD
    }

    /// Whether this is a whole digest. One that is missing or withheld proves nothing.
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.0)
    }

    /// Whether it can stand in what somebody opens. In the copy of a reader without the originals it's withheld.
    pub fn can_be_opened(&self) -> bool {
        self.is_valid() || self.is_withheld()
    }

    /// Whether a server made it: PostgreSQL has MD5 for a text that it doesn't hand out.
    pub fn is_md5(&self) -> bool {
        self.0.len() == 32 && self.0.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for OriginalDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let is_hidden = active_presentation_disclosure() == Some(AdviceDisclosure::Redacted);
        if is_hidden && !self.is_empty() { WITHHELD } else { &self.0 }.serialize(serializer)
    }
}

impl From<String> for OriginalDigest {
    fn from(digest: String) -> Self {
        Self(digest)
    }
}

impl From<&str> for OriginalDigest {
    fn from(digest: &str) -> Self {
        Self(digest.into())
    }
}

impl From<Digest> for OriginalDigest {
    fn from(digest: Digest) -> Self {
        Self(digest.into_string())
    }
}

impl std::ops::Deref for OriginalDigest {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for OriginalDigest {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for OriginalDigest {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for OriginalDigest {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

impl PartialEq<OriginalDigest> for String {
    fn eq(&self, other: &OriginalDigest) -> bool {
        *self == other.0
    }
}

impl PartialEq<OriginalDigest> for str {
    fn eq(&self, other: &OriginalDigest) -> bool {
        *self == other.0
    }
}

impl PartialEq<OriginalDigest> for &str {
    fn eq(&self, other: &OriginalDigest) -> bool {
        **self == other.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advice_sql::{for_any_reader, for_the_store};

    #[test]
    fn a_digest_of_an_original_is_withheld_wherever_it_is_written_for_a_reader_without_the_originals() {
        let digest = OriginalDigest::from(Digest::sha256(b"WHERE code = 4711"));
        assert!(digest.is_valid() && !digest.is_withheld());
        let written = |digest: &OriginalDigest| serde_json::to_string(&[(1, Some(digest))]).unwrap();
        let whole = format!("[[1,\"{}\"]]", digest.as_str());
        assert_eq!(written(&digest), whole);
        assert_eq!(for_any_reader(|| written(&digest)), r#"[[1,"withheld"]]"#);
        assert_eq!(for_any_reader(|| for_the_store(|| written(&digest))), whole);
        let missing = OriginalDigest::default();
        assert_eq!(for_any_reader(|| written(&missing)), r#"[[1,""]]"#, "one that is missing isn't withheld");
        assert!(missing.is_empty() && !missing.is_valid() && !missing.is_withheld());
        let sent: OriginalDigest = serde_json::from_str(r#""withheld""#).unwrap();
        assert!(sent == OriginalDigest::withheld() && sent.is_withheld() && !sent.is_valid());
    }

    #[test]
    fn a_digest_equals_only_its_own_text_whichever_side_it_stands_on() {
        let digest = OriginalDigest::from("9e107d9d372bb6826bd81d3542a419d6");
        for (text, same) in [("9e107d9d372bb6826bd81d3542a419d6", true), ("9e107d9d372bb6826bd81d3542a419d7", false)] {
            let owned = text.to_owned();
            assert_eq!([digest == *text, digest == text, digest == owned], [same; 3], "{text}");
            assert_eq!([*text == digest, text == digest, owned == digest], [same; 3], "{text}");
        }
    }

    #[test]
    fn a_server_digests_with_md5() {
        let of_server = "9e107d9d372bb6826bd81d3542a419d6";
        assert!(OriginalDigest::from(of_server).is_md5());
        for other in [&of_server[1..], &format!("{of_server}0"), &of_server.to_uppercase(), "", "withheld"] {
            assert!(!OriginalDigest::from(other).is_md5(), "{other}");
        }
        assert!(!OriginalDigest::from("9e107d9d372bb6826bd81d3542a419dg").is_md5());
    }
}
