//! The saved operands for a sensitive display value. Authority to compare tokens comes from the caller.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

const TOKEN_PREFIX: &str = "redacted-";
const SHA256_HEX_LENGTH: usize = 64;

/// Non-identifying fallback rendered when a sensitive label was never stamped by workspace ingress.
pub const REDACTED_PLACEHOLDER: &str = "[redacted]";

/// Domain separation for workspace-keyed redaction tokens.
/// Equal strings of different kinds produce distinct tokens under the same workspace key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate, generic_id)]
pub enum SensitiveKind {
    FilePath,
    HostEndpoint,
    SocketEndpoint,
    Incarnation,
    ConnectionName,
    NativeIdentity,
    NativeQualifierKey,
    NativeQualifierValue,
    Epoch,
    Node,
    ScanId,
    ObservationId,
    SourceName,
    FilterFingerprint,
    QueryId,
    Replica,
    AvailabilityGroup,
    DatabaseName,
    EndpointUrl,
    LoginName,
    SessionId,
    SessionGeneration,
    ReplicationSlot,
    WaitType,
    MetricName,
    CounterKey,
    CounterObject,
    CounterName,
    CounterInstance,
    CounterType,
    ResetGeneration,
    PropertyKey,
    PropertyValue,
    NativeState,
    DiskName,
    PartName,
    PartitionId,
    MutationId,
}

impl SensitiveKind {
    pub const ALL: &'static [Self] = &[
        Self::FilePath,
        Self::HostEndpoint,
        Self::SocketEndpoint,
        Self::Incarnation,
        Self::ConnectionName,
        Self::NativeIdentity,
        Self::NativeQualifierKey,
        Self::NativeQualifierValue,
        Self::Epoch,
        Self::Node,
        Self::ScanId,
        Self::ObservationId,
        Self::SourceName,
        Self::FilterFingerprint,
        Self::QueryId,
        Self::Replica,
        Self::AvailabilityGroup,
        Self::DatabaseName,
        Self::EndpointUrl,
        Self::LoginName,
        Self::SessionId,
        Self::SessionGeneration,
        Self::ReplicationSlot,
        Self::WaitType,
        Self::MetricName,
        Self::CounterKey,
        Self::CounterObject,
        Self::CounterName,
        Self::CounterInstance,
        Self::CounterType,
        Self::ResetGeneration,
        Self::PropertyKey,
        Self::PropertyValue,
        Self::NativeState,
        Self::DiskName,
        Self::PartName,
        Self::PartitionId,
        Self::MutationId,
    ];

    /// Stable ASCII kebab-case domain tag mixed into the workspace HMAC input.
    pub const fn domain_tag(self) -> &'static str {
        match self {
            Self::FilePath => "file-path",
            Self::HostEndpoint => "host-endpoint",
            Self::SocketEndpoint => "socket-endpoint",
            Self::Incarnation => "incarnation",
            Self::ConnectionName => "connection-name",
            Self::NativeIdentity => "native-identity",
            Self::NativeQualifierKey => "native-qualifier-key",
            Self::NativeQualifierValue => "native-qualifier-value",
            Self::Epoch => "epoch",
            Self::Node => "node",
            Self::ScanId => "scan-id",
            Self::ObservationId => "observation-id",
            Self::SourceName => "source-name",
            Self::FilterFingerprint => "filter-fingerprint",
            Self::QueryId => "query-id",
            Self::Replica => "replica",
            Self::AvailabilityGroup => "availability-group",
            Self::DatabaseName => "database-name",
            Self::EndpointUrl => "endpoint-url",
            Self::LoginName => "login-name",
            Self::SessionId => "session-id",
            Self::SessionGeneration => "session-generation",
            Self::ReplicationSlot => "replication-slot",
            Self::WaitType => "wait-type",
            Self::MetricName => "metric-name",
            Self::CounterKey => "counter-key",
            Self::CounterObject => "counter-object",
            Self::CounterName => "counter-name",
            Self::CounterInstance => "counter-instance",
            Self::CounterType => "counter-type",
            Self::ResetGeneration => "reset-generation",
            Self::PropertyKey => "property-key",
            Self::PropertyValue => "property-value",
            Self::NativeState => "native-state",
            Self::DiskName => "disk-name",
            Self::PartName => "part-name",
            Self::PartitionId => "partition-id",
            Self::MutationId => "mutation-id",
        }
    }

    /// Fixed placeholder rendered in SQL and plan redaction at the redacted disclosure level.
    /// Keeps existing spellings (`[database]`, `[server]`); every other kind uses `[<domain_tag>]`.
    pub const fn sql_placeholder(self) -> &'static str {
        match self {
            Self::DatabaseName => "[database]",
            Self::HostEndpoint | Self::SocketEndpoint => "[server]",
            Self::FilePath => "[file-path]",
            Self::Incarnation => "[incarnation]",
            Self::ConnectionName => "[connection-name]",
            Self::NativeIdentity => "[native-identity]",
            Self::NativeQualifierKey => "[native-qualifier-key]",
            Self::NativeQualifierValue => "[native-qualifier-value]",
            Self::Epoch => "[epoch]",
            Self::Node => "[node]",
            Self::ScanId => "[scan-id]",
            Self::ObservationId => "[observation-id]",
            Self::SourceName => "[source-name]",
            Self::FilterFingerprint => "[filter-fingerprint]",
            Self::QueryId => "[query-id]",
            Self::Replica => "[replica]",
            Self::AvailabilityGroup => "[availability-group]",
            Self::EndpointUrl => "[endpoint-url]",
            Self::LoginName => "[login-name]",
            Self::SessionId => "[session-id]",
            Self::SessionGeneration => "[session-generation]",
            Self::ReplicationSlot => "[replication-slot]",
            Self::WaitType => "[wait-type]",
            Self::MetricName => "[metric-name]",
            Self::CounterKey => "[counter-key]",
            Self::CounterObject => "[counter-object]",
            Self::CounterName => "[counter-name]",
            Self::CounterInstance => "[counter-instance]",
            Self::CounterType => "[counter-type]",
            Self::ResetGeneration => "[reset-generation]",
            Self::PropertyKey => "[property-key]",
            Self::PropertyValue => "[property-value]",
            Self::NativeState => "[native-state]",
            Self::DiskName => "[disk-name]",
            Self::PartName => "[part-name]",
            Self::PartitionId => "[partition-id]",
            Self::MutationId => "[mutation-id]",
        }
    }
}

/// A canonical token spelling. Parsing a token establishes its shape only.
#[derive(Clone, Debug, Eq, PartialOrd, Ord, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(try_from = "String")]
#[ts(type = "string")]
#[engine_owners(api = crate)]
pub struct RedactionToken(String);

impl RedactionToken {
    pub fn parse(value: &str) -> crate::Result<Self> {
        Self::validate(value)?;
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Compare two keyed redaction tokens in constant time without short-circuiting on the first differing byte.
    pub fn ct_eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }

    fn validate(value: &str) -> crate::Result<()> {
        if value.strip_prefix(TOKEN_PREFIX).is_some_and(|digest| {
            digest.len() == SHA256_HEX_LENGTH
                && digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }) {
            Ok(())
        } else {
            Err(crate::invalid_source())
        }
    }
}

impl std::hash::Hash for RedactionToken {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl PartialEq for RedactionToken {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

/// Compare two byte slices in constant time without short-circuiting on length mismatch
/// or the first differing byte.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    constant_time_eq_steps(left, right).0
}

fn constant_time_eq_steps(left: &[u8], right: &[u8]) -> (bool, usize) {
    let mut diff = std::hint::black_box(left.len() ^ right.len());
    let len = left.len().max(right.len());
    let mut steps = 0usize;
    for index in 0..len {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        diff |= usize::from(std::hint::black_box(a) ^ std::hint::black_box(b));
        steps += 1;
    }
    (std::hint::black_box(diff) == 0, steps)
}

impl TryFrom<String> for RedactionToken {
    type Error = crate::Error;

    fn try_from(value: String) -> crate::Result<Self> {
        Self::validate(&value)?;
        Ok(Self(value))
    }
}

impl fmt::Display for RedactionToken {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.as_str())
    }
}

/// Render a sensitive label in a shared artifact. For a typed field, use
/// [`SensitiveValue::redact_for_share`] to preserve the equality operand in the wire value.
pub fn shared_sensitive_label(value: &SensitiveValue) -> &str {
    value.token.as_ref().map(RedactionToken::as_str).unwrap_or(REDACTED_PLACEHOLDER)
}

/// Physical paths are not public identifiers. Logical catalog names stay recognizable; path-shaped values
/// use their workspace-stamped token or collapse to [`REDACTED_PLACEHOLDER`].
pub fn shareable_stamped_name(raw: &str, token: Option<&RedactionToken>) -> String {
    if raw.contains(['/', '\\']) {
        token.map_or_else(|| REDACTED_PLACEHOLDER.to_owned(), |token| token.as_str().to_owned())
    } else {
        raw.to_owned()
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// One pre-stamped `(kind, raw) -> token` pair attached to a private copy by workspace ingress.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct RedactionStampEntry {
    pub kind: SensitiveKind,
    pub raw: String,
    pub token: RedactionToken,
}

impl fmt::Debug for RedactionStampEntry {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("RedactionStampEntry")
            .field("kind", &self.kind)
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

/// Pre-stamped redaction tokens computed at workspace ingress.
/// Carries no key and performs no hashing; sharing drops every entry and marks [`Self::already_shared`].
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct RedactionStamps {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    entries: Vec<RedactionStampEntry>,
    #[serde(default, skip_serializing_if = "is_false")]
    already_shared: bool,
    // Only the in-memory publication owns its issued aliases. A saved or caller-supplied
    // placeholder-shaped finding ID is never evidence that this process issued it.
    #[serde(skip)]
    published_aliases: Option<Vec<crate::FindingId>>,
}

impl RedactionStamps {
    pub fn from_entries(entries: BTreeMap<(SensitiveKind, String), RedactionToken>) -> Self {
        let entries =
            entries.into_iter().map(|((kind, raw), token)| RedactionStampEntry { kind, raw, token }).collect();
        Self { entries, ..Self::default() }
    }

    /// Add labels derived after snapshot analysis without restamping the original evidence.
    /// A shared projection is final and cannot regain private entries.
    pub fn extend_derived(&mut self, mut derived: BTreeMap<(SensitiveKind, String), RedactionToken>) {
        if self.already_shared || derived.is_empty() {
            return;
        }
        // Keep the original receipt if a derived label also occurred in the snapshot.
        derived.extend(self.entries.drain(..).map(|entry| ((entry.kind, entry.raw), entry.token)));
        *self = Self::from_entries(derived);
    }

    pub fn shared() -> Self {
        Self { already_shared: true, ..Self::default() }
    }

    /// Keep a receipt for previously projected public report IDs. Neither the receipt nor
    /// its shared stamp marker belongs on the public report wire.
    pub fn published_report<'a>(ids: impl IntoIterator<Item = &'a crate::FindingId>) -> Self {
        let mut aliases = ids
            .into_iter()
            .filter(|id| {
                let Some((_, subject)) = id.split_once(':') else { return false };
                if let Some(suffix) = subject.strip_prefix(REDACTED_PLACEHOLDER) {
                    return suffix.is_empty()
                        || suffix.strip_prefix('-').is_some_and(|ordinal| {
                            !ordinal.starts_with('0')
                                && ordinal.parse::<usize>().is_ok_and(|value| value.to_string() == ordinal)
                        });
                }
                RedactionToken::validate(subject).is_ok()
            })
            .cloned()
            .collect::<Vec<_>>();
        aliases.sort_unstable();
        aliases.dedup();
        Self { published_aliases: Some(aliases), ..Self::shared() }
    }

    pub fn issued_alias(&self, id: &crate::FindingId) -> bool {
        self.published_aliases.as_ref().is_some_and(|aliases| aliases.binary_search(id).is_ok())
    }

    pub fn omit_from_snapshot(stamps: &Option<Self>) -> bool {
        stamps.as_ref().is_none_or(|stamps| stamps.published_aliases.is_some())
    }

    pub fn is_already_shared(&self) -> bool {
        self.already_shared
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && !self.already_shared
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn lookup(&self) -> StampLookup<'_> {
        let tokens = self.entries.iter().map(|entry| ((entry.kind, entry.raw.as_str()), &entry.token)).collect();
        StampLookup { tokens, already_shared: self.already_shared }
    }
}

impl fmt::Debug for RedactionStamps {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("RedactionStamps")
            .field("count", &self.entries.len())
            .field("already_shared", &self.already_shared)
            .finish()
    }
}

/// Read-only token resolver used by keyless redaction walks below the workspace boundary.
#[derive(Default)]
pub struct StampLookup<'a> {
    tokens: BTreeMap<(SensitiveKind, &'a str), &'a RedactionToken>,
    already_shared: bool,
}

impl<'a> StampLookup<'a> {
    pub fn unstamped() -> Self {
        Self::default()
    }

    pub fn shared() -> Self {
        Self { tokens: BTreeMap::new(), already_shared: true }
    }

    pub fn is_already_shared(&self) -> bool {
        self.already_shared
    }

    /// Incoming text that resembles an issued token is still a new raw label.
    pub fn token(&self, kind: SensitiveKind, raw: &str) -> Option<&'a RedactionToken> {
        self.tokens.get(&(kind, raw)).copied()
    }

    /// Resolve a sensitive raw string to its workspace-stamped token.
    /// Never hashes, never returns cleartext, and only preserves token-shaped text when this copy
    /// already carries explicit shared provenance.
    pub fn mask(&self, kind: SensitiveKind, raw: &str) -> String {
        // A missing database label cannot become comparable by stamping it.
        if kind == SensitiveKind::DatabaseName && !crate::identity::database_name_known(raw) {
            return REDACTED_PLACEHOLDER.to_owned();
        }
        if let Some(token) = self.token(kind, raw) {
            token.as_str().to_owned()
        } else if self.already_shared && RedactionToken::parse(raw).is_ok() {
            raw.to_owned()
        } else {
            REDACTED_PLACEHOLDER.to_owned()
        }
    }

    /// Physical paths are masked under [`SensitiveKind::FilePath`]; logical catalog names stay readable.
    pub fn mask_if_path(&self, raw: &str) -> String {
        if raw.contains(['/', '\\']) { self.mask(SensitiveKind::FilePath, raw) } else { raw.to_owned() }
    }
}

/// A private label and its optional equality operand. Plain text alone establishes no matching identity.
#[derive(Clone, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct SensitiveValue {
    pub token: Option<RedactionToken>,
    pub plain: Option<String>,
}

impl SensitiveValue {
    /// Compare only after both values' provenance has been admitted in the same workspace.
    pub fn matches_token_in_same_workspace(&self, other: &Self) -> bool {
        matches!((&self.token, &other.token), (Some(left), Some(right)) if left.ct_eq(right))
    }

    pub fn display_value(&self) -> Option<&str> {
        self.plain.as_deref().or_else(|| self.token.as_ref().map(RedactionToken::as_str))
    }

    pub fn redact_for_share(&mut self) {
        self.plain = None;
    }

    #[must_use]
    pub fn into_shared(mut self) -> Self {
        self.redact_for_share();
        self
    }
}

impl fmt::Display for SensitiveValue {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.display_value().unwrap_or(REDACTED_PLACEHOLDER))
    }
}

impl fmt::Debug for SensitiveValue {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("SensitiveValue")
            .field("token", &self.token)
            .field("has_plain", &self.plain.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EngineId, OwnerVisitor};
    use std::collections::BTreeSet;

    #[test]
    fn only_a_live_report_projection_can_attest_a_placeholder_or_ordinal() {
        let placeholder = crate::FindingId::from_static("config:[redacted]");
        let ordinal = crate::FindingId::from_static("config:[redacted]-2");
        let raw = crate::FindingId::from_static("config:[redacted]-private");
        let stamps = RedactionStamps::published_report([&ordinal, &raw, &placeholder]);
        assert!(stamps.issued_alias(&placeholder));
        assert!(stamps.issued_alias(&ordinal));
        assert!(!stamps.issued_alias(&raw));
        assert_eq!(stamps.len(), 0);
        let wire = serde_json::to_value(&stamps).unwrap();
        assert_eq!(wire, serde_json::json!({"already_shared": true}));
        let copy: RedactionStamps = serde_json::from_value(wire).unwrap();
        assert!(!copy.issued_alias(&ordinal));
        let forged = serde_json::json!({"already_shared": true, "published_aliases": [ordinal]});
        assert!(serde_json::from_value::<RedactionStamps>(forged).is_err());
    }

    #[test]
    fn token_has_one_wire_spelling_and_makes_no_owner_claim() {
        let wire = format!("redacted-{}", "ae".repeat(32));
        let token = RedactionToken::parse(&wire).unwrap();
        assert_eq!(token.to_string(), wire);
        let encoded = serde_json::to_string(&token).unwrap();
        assert_eq!(encoded, format!("\"{wire}\""));
        assert_eq!(serde_json::from_str::<RedactionToken>(&encoded).unwrap(), token);
        let shared = SensitiveValue { token: Some(token), plain: None };
        OwnerVisitor::<EngineId>::walk(&shared, &mut |_| panic!("a token is not an engine owner")).unwrap();

        for invalid in
            [wire.to_uppercase(), format!("{wire}0"), format!("redacted-{}", "g".repeat(64)), "redacted-".into()]
        {
            assert!(RedactionToken::parse(&invalid).is_err());
            assert!(serde_json::from_value::<RedactionToken>(serde_json::json!(invalid)).is_err());
        }
    }

    #[test]
    fn sharing_drops_plain_and_absence_never_matches_as_identity() {
        let token = RedactionToken::parse(&format!("redacted-{}", "a".repeat(64))).unwrap();
        let private = SensitiveValue { token: Some(token), plain: Some("private label".into()) };
        let shared = private.clone().into_shared();
        assert_eq!(private.display_value(), Some("private label"));
        assert_eq!(shared.display_value(), shared.token.as_ref().map(RedactionToken::as_str));
        assert!(shared.plain.is_none());
        assert!(private.matches_token_in_same_workspace(&shared));
        let raw = SensitiveValue { token: None, plain: Some("private label".into()) };
        let detached = raw.clone().into_shared();
        assert!(!raw.matches_token_in_same_workspace(&raw));
        assert!(!detached.matches_token_in_same_workspace(&detached));
        assert!(!detached.matches_token_in_same_workspace(&shared));
        assert!(!format!("{private:?}").contains("private label"));
        assert_eq!(shared_sensitive_label(&raw), REDACTED_PLACEHOLDER);
        assert_eq!(shared_sensitive_label(&detached), REDACTED_PLACEHOLDER);
    }

    #[test]
    fn sensitive_kinds_have_unique_ascii_domain_tags() {
        let mut tags = BTreeSet::new();
        for &kind in SensitiveKind::ALL {
            let tag = kind.domain_tag();
            assert!(!tag.is_empty());
            assert!(tag.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'), "{tag}");
            assert!(tags.insert(tag), "duplicate domain tag {tag}");
        }
    }

    #[test]
    fn stamp_lookup_never_bypasses_token_shaped_raw_input_and_debug_omits_raw() {
        let token_a = RedactionToken::parse(&format!("redacted-{}", "a".repeat(64))).unwrap();
        let token_b = RedactionToken::parse(&format!("redacted-{}", "b".repeat(64))).unwrap();
        let stamps = RedactionStamps::from_entries(BTreeMap::from([
            ((SensitiveKind::HostEndpoint, "db.internal:5432".into()), token_a.clone()),
            ((SensitiveKind::FilePath, token_a.as_str().into()), token_b.clone()),
        ]));
        assert!(!format!("{stamps:?}").contains("db.internal"));
        let lookup = stamps.lookup();
        assert_eq!(lookup.mask(SensitiveKind::HostEndpoint, "db.internal:5432"), token_a.as_str());
        // Different kind for the same string does not match the wrong domain.
        assert_eq!(lookup.mask(SensitiveKind::Node, "db.internal:5432"), REDACTED_PLACEHOLDER);
        // Token-shaped raw input on a fresh copy resolves to its stamped token, never bypassing.
        assert_eq!(lookup.mask(SensitiveKind::FilePath, token_a.as_str()), token_b.as_str());
        assert_eq!(lookup.mask(SensitiveKind::Node, token_a.as_str()), REDACTED_PLACEHOLDER);

        let shared = RedactionStamps::shared();
        assert!(shared.is_already_shared());
        let shared_lookup = shared.lookup();
        assert_eq!(shared_lookup.mask(SensitiveKind::Node, token_a.as_str()), token_a.as_str());
        assert_eq!(shared_lookup.mask(SensitiveKind::Node, "plain-node"), REDACTED_PLACEHOLDER);
    }

    #[test]
    fn shared_labels_never_take_plain_text_as_identity() {
        let unstamped = SensitiveValue { token: None, plain: Some("private label".into()) };
        let empty = unstamped.clone().into_shared();
        assert_eq!(shared_sensitive_label(&unstamped), "[redacted]");
        assert_eq!(shared_sensitive_label(&empty), "[redacted]");
        assert!(!unstamped.matches_token_in_same_workspace(&empty));
    }

    #[test]
    fn redaction_token_constant_time_equality_handles_first_middle_and_last_byte_differences() {
        let base = RedactionToken::parse(&format!("redacted-{}", "a".repeat(64))).unwrap();
        let same = RedactionToken::parse(&format!("redacted-{}", "a".repeat(64))).unwrap();
        let diff_first = RedactionToken::parse(&format!("redacted-b{}", "a".repeat(63))).unwrap();
        let diff_mid = RedactionToken::parse(&format!("redacted-{}b{}", "a".repeat(31), "a".repeat(32))).unwrap();
        let diff_last = RedactionToken::parse(&format!("redacted-{}b", "a".repeat(63))).unwrap();
        assert!(base.ct_eq(&same));
        assert_eq!(base, same);
        for other in [&diff_first, &diff_mid, &diff_last] {
            assert!(!base.ct_eq(other));
            assert_ne!(&base, other);
        }
    }

    #[test]
    fn constant_time_eq_evaluates_every_position_without_early_length_return() {
        assert_eq!(constant_time_eq_steps(b"", b""), (true, 0));
        assert_eq!(constant_time_eq_steps(b"same", b"same"), (true, 4));
        assert_eq!(constant_time_eq_steps(b"same", b"samx"), (false, 4));
        assert_eq!(constant_time_eq_steps(b"short", b"longer-expected"), (false, 15));
        assert_eq!(constant_time_eq_steps(b"longer-expected", b"short"), (false, 15));
        assert_eq!(constant_time_eq_steps(b"", b"expected"), (false, 8));
        assert_eq!(constant_time_eq_steps(b"abc", b"abc\0"), (false, 4));
        assert_eq!(constant_time_eq_steps(b"abc\0", b"abc"), (false, 4));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"", b"\0"));
        assert!(!constant_time_eq(b"abc", b"abc\0"));
        assert!(!constant_time_eq(b"abc\0", b"abc"));
    }

    #[test]
    fn sensitive_kind_sql_placeholders_keep_existing_spellings_and_never_use_generic_redacted() {
        assert_eq!(SensitiveKind::DatabaseName.sql_placeholder(), "[database]");
        assert_eq!(SensitiveKind::HostEndpoint.sql_placeholder(), "[server]");
        assert_eq!(SensitiveKind::SocketEndpoint.sql_placeholder(), "[server]");
        for &kind in SensitiveKind::ALL {
            let placeholder = kind.sql_placeholder();
            assert!(placeholder.starts_with('[') && placeholder.ends_with(']'), "{kind:?} => {placeholder}");
            assert_ne!(placeholder, REDACTED_PLACEHOLDER, "{kind:?}");
            if !matches!(
                kind,
                SensitiveKind::DatabaseName | SensitiveKind::HostEndpoint | SensitiveKind::SocketEndpoint
            ) {
                assert_eq!(placeholder, format!("[{}]", kind.domain_tag()), "{kind:?}");
            }
        }
    }
}
