//! Workspace signing keys. Each owner supplies its own key, message framing and failure policy.
use culprit_model::{Secret, Zeroizing};
use hmac::{Hmac, KeyInit, Mac, digest::FixedOutput};
use sha2::Sha256;

pub(crate) struct HmacSha256Key(Secret<Box<[u8]>>);

culprit_model::never_implements!(HmacSha256Key: std::fmt::Debug);
culprit_model::never_implements!(HmacSha256Key: Clone);
culprit_model::never_implements!(HmacSha256Key: serde::Serialize);
culprit_model::never_implements!(HmacSha256Key: serde::de::DeserializeOwned);

impl HmacSha256Key {
    pub(crate) fn new(bytes: &[u8]) -> Self {
        Self(Secret::new(bytes.into()))
    }

    fn authenticate(&self, parts: &[&[u8]]) -> Hmac<Sha256> {
        let mut mac = Hmac::new_from_slice(self.0.expose_value()).expect("HMAC accepts keys of any length");
        for part in parts {
            mac.update(part);
        }
        mac
    }

    pub(crate) fn sign(&self, parts: &[&[u8]]) -> Zeroizing<Box<[u8]>> {
        let mut tag = Zeroizing::new(vec![0u8; 32].into_boxed_slice());
        self.authenticate(parts).finalize_into((&mut tag[..]).try_into().expect("SHA-256 tag length"));
        tag
    }

    pub(crate) fn verify(&self, parts: &[&[u8]], expected: &[u8]) -> bool {
        self.authenticate(parts).verify_slice(expected).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_stay_on_the_heap_and_message_state_is_wiped_on_drop() {
        fn zeroizes<T: culprit_model::ZeroizeOnDrop>() {}
        zeroizes::<Secret<Box<[u8]>>>();
        zeroizes::<Sha256>();
        assert!(std::mem::needs_drop::<Hmac<Sha256>>());
        let HmacSha256Key(material) = HmacSha256Key::new(b"fixture");
        let _: Secret<Box<[u8]>> = material;
    }
}
