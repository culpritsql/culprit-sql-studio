//! Account issuance and retirement are authenticated independently of the editable declaration.
use super::{Store, io_error, validate_name};
use crate::redaction_ingress::HmacSha256Key;
use culprit_model::error::{Error, Result};
use culprit_protocol::connection::ConnectionSpec;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, fs, io::Read};

const FORMAT: u32 = 1;
const MAX_REGISTRY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ACCOUNTS: usize = 8192;
const KEY_BYTES: usize = 32;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasswordAccounts {
    format: u32,
    workspace: String,
    #[serde(deserialize_with = "unique_accounts")]
    accounts: BTreeMap<String, Issuance>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Issuance {
    saved_id: String,
    destination: String,
    retired: bool,
    proof: String,
}

impl PasswordAccounts {
    pub(super) fn load(store: &Store) -> Result<Self> {
        let path = store.file.with_extension("credentials.json");
        let bytes = match crate::private_fs::open_private_regular(&path) {
            Ok(file) => read_bounded(file, MAX_REGISTRY_BYTES, store)?,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && fs::symlink_metadata(&path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(Self::default());
            }
            Err(error) => {
                return Err(io_error(&path, error).with_hint(culprit_model::message!("engine.store.disputed_id_hint")));
            }
        };
        let accounts: Self = serde_json::from_slice(&bytes).map_err(|_| store.disputed_id())?;
        if accounts.format != FORMAT || accounts.workspace != workspace(store)? {
            return Err(store.disputed_id());
        }
        let key = authority(store, false)?;
        for (account, issuance) in &accounts.accounts {
            let proof = decode_proof(&issuance.proof).ok_or_else(|| store.disputed_id())?;
            if !valid_account(account)
                || validate_name(&issuance.saved_id).is_err()
                || !culprit_model::valid_digest(&issuance.destination)
                || !key.verify(
                    &[&accounts.payload(account, &issuance.saved_id, &issuance.destination, issuance.retired)?],
                    &proof,
                )
            {
                return Err(store.disputed_id());
            }
        }
        Ok(accounts)
    }

    pub(super) fn issue(&mut self, store: &Store, account: String, id: &str, destination: &str) -> Result<()> {
        if self.accounts.len() >= MAX_ACCOUNTS || self.accounts.contains_key(&account) {
            return Err(store.disputed_id());
        }
        self.workspace = workspace(store)?;
        let key = authority(store, true)?;
        let proof = key.sign(&[&self.payload(&account, id, destination, false)?]);
        self.accounts.insert(
            account,
            Issuance {
                saved_id: id.into(),
                destination: destination.into(),
                retired: false,
                proof: hex(proof.as_ref()),
            },
        );
        Ok(())
    }

    pub(super) fn write(&mut self, store: &Store) -> Result<()> {
        let path = store.file.with_extension("credentials.json");
        self.format = FORMAT;
        self.workspace = workspace(store)?;
        let bytes = serde_json::to_vec(self).map_err(|error| Error::internal(error.to_string()))?;
        if bytes.len() as u64 > MAX_REGISTRY_BYTES {
            return Err(store.disputed_id());
        }
        crate::private_fs::write_atomic(&path, &bytes).map_err(|error| io_error(&path, error))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    pub(super) fn allows(&self, account: &str, id: &str) -> bool {
        self.accounts.get(account).is_some_and(|issuance| issuance.saved_id == id && !issuance.retired)
    }

    pub(super) fn matches_destination(&self, account: &str, id: &str, destination: &str) -> bool {
        self.accounts
            .get(account)
            .is_some_and(|issuance| issuance.saved_id == id && !issuance.retired && issuance.destination == destination)
    }

    pub(super) fn into_accounts(self) -> impl Iterator<Item = String> {
        self.accounts.into_keys()
    }

    pub(super) fn retire(&mut self, store: &Store, account: &str) -> Result<bool> {
        let Some(registered) = self.accounts.get(account) else { return Ok(false) };
        if !registered.retired {
            let payload = self.payload(account, &registered.saved_id, &registered.destination, true)?;
            let proof = authority(store, false)?.sign(&[&payload]);
            let registered = self.accounts.get_mut(account).ok_or_else(|| store.disputed_id())?;
            registered.retired = true;
            registered.proof = hex(proof.as_ref());
            self.write(store)?;
        }
        Ok(true)
    }

    pub(super) fn remove(&mut self, account: &str) -> bool {
        self.accounts.get(account).is_some_and(|issuance| issuance.retired) && self.accounts.remove(account).is_some()
    }

    fn payload(&self, account: &str, id: &str, destination: &str, retired: bool) -> Result<Vec<u8>> {
        serde_json::to_vec(&("culprit-password-issuance-v1", &self.workspace, account, id, destination, retired))
            .map_err(|error| Error::internal(error.to_string()))
    }
}

pub(super) fn destination(spec: &ConnectionSpec) -> Result<String> {
    serde_json::to_vec(&(
        "password-destination-v1",
        &spec.engine,
        &spec.host,
        spec.port,
        &spec.user,
        &spec.auth,
        &spec.ssh,
    ))
    .map(|data| culprit_model::plan::digest(&data))
    .map_err(|error| Error::internal(error.to_string()))
}

fn read_bounded(file: fs::File, limit: u64, store: &Store) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(limit + 1).read_to_end(&mut bytes).map_err(|error| io_error(&store.file, error))?;
    if bytes.len() as u64 > limit {
        return Err(store.disputed_id());
    }
    Ok(bytes)
}

fn authority(store: &Store, allow_create: bool) -> Result<HmacSha256Key> {
    let path = store.file.with_extension("credential-key");
    let bytes = match crate::private_fs::open_private_regular(&path) {
        Ok(file) => read_bounded(file, KEY_BYTES as u64, store)?,
        Err(error) if allow_create && error.kind() == std::io::ErrorKind::NotFound => {
            let mut secret = zeroize::Zeroizing::new(vec![0; KEY_BYTES]);
            SystemRandom::new().fill(&mut secret).map_err(|_| store.disputed_id())?;
            crate::private_fs::write_new(&path, &secret).map_err(|error| io_error(&path, error))?;
            secret
        }
        Err(_) => return Err(store.disputed_id()),
    };
    if bytes.len() != KEY_BYTES {
        return Err(store.disputed_id());
    }
    Ok(HmacSha256Key::new(&bytes))
}

fn workspace(store: &Store) -> Result<String> {
    let parent = store.file.parent().ok_or_else(|| store.disputed_id())?;
    let canonical = parent.canonicalize().map_err(|error| io_error(parent, error))?;
    Ok(culprit_model::plan::digest(canonical.as_os_str().as_encoded_bytes()))
}

fn unique_accounts<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, Issuance>, D::Error> {
    use serde::de::{Error as _, MapAccess, Visitor};

    struct Accounts;
    impl<'de> Visitor<'de> for Accounts {
        type Value = BTreeMap<String, Issuance>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a bounded map of uniquely issued password accounts")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut values: A) -> std::result::Result<Self::Value, A::Error> {
            let mut accounts = BTreeMap::new();
            while let Some((account, issuance)) = values.next_entry::<String, Issuance>()? {
                if accounts.len() >= MAX_ACCOUNTS
                    || !valid_account(&account)
                    || validate_name(&issuance.saved_id).is_err()
                    || accounts.insert(account, issuance).is_some()
                {
                    return Err(A::Error::custom("invalid or duplicate password issuance"));
                }
            }
            Ok(accounts)
        }
    }

    deserializer.deserialize_map(Accounts)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_proof(proof: &str) -> Option<[u8; 32]> {
    if !culprit_model::valid_digest(proof) {
        return None;
    }
    let mut decoded = [0; 32];
    for (index, byte) in decoded.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&proof[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(decoded)
}

fn valid_account(account: &str) -> bool {
    account
        .strip_prefix("password-conn-")
        .is_some_and(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroizing_hmac_matches_ring_hmac_sha256_and_rfc4231_for_saved_credential_proofs() {
        assert!(
            std::mem::needs_drop::<HmacSha256Key>(),
            "password_accounts authority must hold zeroizing key pads instead of non-Drop ring::hmac::Key"
        );

        // RFC 4231 Test Case 2 ("Jefe") & Test Case 6 (>64-byte 131-byte key), plus 32-byte KEY_BYTES and 64-byte block key.
        let rfc4231_tc2 = hex(HmacSha256Key::new(b"Jefe").sign(&[b"what do ya want for nothing?"]).as_ref());
        assert_eq!(rfc4231_tc2, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

        let rfc4231_tc6 = hex(HmacSha256Key::new(&[0xaau8; 131])
            .sign(&[b"Test Using Larger Than Block-Size Key - Hash Key First"])
            .as_ref());
        assert_eq!(rfc4231_tc6, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");

        let accounts = PasswordAccounts { workspace: "0123456789abcdef".repeat(4), ..Default::default() };
        let payload = accounts
            .payload(
                "password-conn-0123456789abcdef0123456789abcdef",
                "orders-prod",
                &"fedcba9876543210".repeat(4),
                false,
            )
            .unwrap();

        for key_bytes in
            [b"".as_slice(), b"short-16-byte-ky".as_slice(), &[0x5au8; KEY_BYTES], &[0x3cu8; 64], &[0xa5u8; 131]]
        {
            let zeroizing_key = HmacSha256Key::new(key_bytes);
            let ring_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key_bytes);
            let expected = ring::hmac::sign(&ring_key, &payload);
            let actual = zeroizing_key.sign(&[&payload]);
            assert_eq!(actual.as_ref(), expected.as_ref(), "bit-for-bit equivalence for key len {}", key_bytes.len());
            assert!(zeroizing_key.verify(&[&payload], expected.as_ref()));

            for flip_idx in [0, 15, 31] {
                let mut tampered = decode_proof(&hex(expected.as_ref())).unwrap();
                tampered[flip_idx] ^= 0x01;
                assert!(!zeroizing_key.verify(&[&payload], &tampered));
            }
            assert!(!zeroizing_key.verify(&[&payload], &[]));
            assert!(!zeroizing_key.verify(&[&payload], &expected.as_ref()[..31]));
        }
    }
}
