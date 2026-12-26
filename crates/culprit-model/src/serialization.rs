//! Count and fingerprint compact JSON without keeping a second copy of native data.
use crate::Digest;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::io::{self, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonSizeError {
    LimitExceeded,
    Serialization,
}

struct CountedBytes {
    count: usize,
    limit: usize,
    exceeded: bool,
}

impl Write for CountedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.count) {
            self.exceeded = true;
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        self.count += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Count compact JSON bytes, including UTF-8 and escaping, and stop at the limit. Error values never retain the
/// serialized input or a custom serializer's potentially sensitive error message.
pub fn json_size(value: &impl Serialize, limit: usize) -> Result<usize, JsonSizeError> {
    let mut writer = CountedBytes { count: 0, limit, exceeded: false };
    serde_json::to_writer(&mut writer, value)
        .map_err(|_| if writer.exceeded { JsonSizeError::LimitExceeded } else { JsonSizeError::Serialization })?;
    Ok(writer.count)
}

/// Serialization errors may contain private native data. Only the failure crosses this boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JsonEncodingError;

#[derive(Default)]
struct HashWriter(Sha256);

impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Digest {
    /// Hash the exact compact JSON representation, without a line terminator. It's that of the stored value, so an ID or a
    /// receipt stays the same whoever reads.
    pub fn json(value: &(impl Serialize + ?Sized)) -> Result<Self, JsonEncodingError> {
        crate::advice_sql::for_the_store(|| Self::written(value))
    }

    /// Hash of what every reader sees of `value`, for an ID that somebody is shown. An ID names something, so it's the same
    /// whatever the hidden values are, and nobody can try values on it. To prove that something is unchanged takes
    /// [`Self::json`], and such a digest is an [`OriginalDigest`](crate::OriginalDigest).
    pub fn id(value: &(impl Serialize + ?Sized)) -> Result<Self, JsonEncodingError> {
        use crate::advice_sql::{for_any_reader, for_the_store};
        // Whoever reads just now can see more than others.
        for_the_store(|| for_any_reader(|| Self::written(value)))
    }

    fn written(value: &(impl Serialize + ?Sized)) -> Result<Self, JsonEncodingError> {
        let mut writer = HashWriter::default();
        serde_json::to_writer(&mut writer, value).map_err(|_| JsonEncodingError)?;
        Ok(Self::from_sha256(writer.0.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streamed_fingerprints_preserve_the_exact_json_representation_and_numeric_sign() {
        let fields = ["é", "line\n\"\\", "日本語", &"x".repeat(8193)];
        let value = (&fields, 9_007_199_254_740_993_u64, -0.0, Some(false), Option::<()>::None);
        assert_eq!(Digest::json(&value).unwrap(), Digest::sha256(&serde_json::to_vec(&value).unwrap()));
        assert_ne!(Digest::json(&-0.0).unwrap(), Digest::json(&0.0).unwrap());
        assert_eq!(Digest::sha256(b"abc").as_str(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn a_digest_is_that_of_the_stored_value_for_every_reader() {
        let client: crate::ClientName = serde_json::from_value("Server=zz;Pwd=ZzqPw5hT2kWd".into()).unwrap();
        let stored = Digest::sha256(&serde_json::to_vec(&client).unwrap());
        assert_eq!(crate::advice_sql::for_any_reader(|| Digest::json(&client).unwrap()), stored);
    }

    #[test]
    fn an_id_covers_what_every_reader_sees_whoever_reads() {
        use crate::{AdviceDisclosure, OriginalDigest, advice_sql};
        let of = |original: &[u8]| ("orders", OriginalDigest::from(Digest::sha256(original)));
        let id = Digest::id(&of(b"WHERE id = 41")).unwrap();
        assert_eq!(id, Digest::id(&of(b"WHERE id = 42")).unwrap());
        assert_ne!(Digest::json(&of(b"WHERE id = 41")).unwrap(), Digest::json(&of(b"WHERE id = 42")).unwrap());
        assert_ne!(id, Digest::id(&("stock", of(b"WHERE id = 41").1)).unwrap());
        assert_eq!(id, Digest::sha256(br#"["orders","withheld"]"#), "a reader can check it");
        for disclosure in [AdviceDisclosure::Redacted, AdviceDisclosure::Granted] {
            advice_sql::with_disclosure(disclosure, || {
                assert_eq!(Digest::id(&of(b"WHERE id = 41")).unwrap(), id);
            });
        }
    }

    #[test]
    fn encoded_bytes_include_utf8_escaping_and_collection_delimiters() {
        let value = serde_json::json!({"native": ["é", "query\n\"\\", "日本語"]});
        let expected = serde_json::to_vec(&value).unwrap().len();
        assert_eq!(json_size(&value, expected), Ok(expected));
        assert_eq!(json_size(&value, expected - 1), Err(JsonSizeError::LimitExceeded));
        assert_eq!(json_size(&value, 0), Err(JsonSizeError::LimitExceeded));
    }

    #[test]
    fn a_byte_limit_stops_a_streaming_serializer_before_the_full_sequence_is_visited() {
        use serde::ser::SerializeSeq;
        struct Sequence(std::cell::Cell<usize>);
        impl Serialize for Sequence {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut sequence = serializer.serialize_seq(Some(1000))?;
                for _ in 0..1000 {
                    self.0.set(self.0.get() + 1);
                    sequence.serialize_element("private-native-content")?;
                }
                sequence.end()
            }
        }
        let sequence = Sequence(std::cell::Cell::new(0));
        assert_eq!(json_size(&sequence, 16), Err(JsonSizeError::LimitExceeded));
        assert_eq!(sequence.0.get(), 1);
    }

    #[test]
    fn encoding_failures_are_distinct_from_capacity_and_do_not_expose_input() {
        struct Invalid;
        impl Serialize for Invalid {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("private-native-serialization-error-canary"))
            }
        }
        assert_eq!(Digest::json(&Invalid), Err(JsonEncodingError));
        let error = json_size(&Invalid, 1024).unwrap_err();
        assert_eq!(error, JsonSizeError::Serialization);
        assert!(!format!("{error:?}").contains("canary"));
    }
}
