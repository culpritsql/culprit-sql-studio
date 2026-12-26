//! What a participant waited for, in words that can be published.
use super::bounded;
use culprit_model::{
    plan::deadlock::disclosure,
    redact::{REDACTED_PLACEHOLDER, is_state_word, public},
    wait_resources::ObservedWaitResource,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A server's full name of a lock can hold a value: the key that an application chose, or the row that it locks. So
/// nobody can put a whole name here.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedWaitResource {
    /// A page, or a lock with its hash. The owner of the engine left out what an application chose when it read the row.
    Identified { resource: ObservedWaitResource },
    /// Only the kind of the lock, in the server's own word such as `KEY`.
    Lock { lock: String },
    /// A lock of a deadlock graph. The first one is 1, and a shared graph calls it `r1`.
    GraphLock { lock: String, place: u32 },
}

impl DerivedWaitResource {
    pub(super) fn is_valid(&self) -> bool {
        match self {
            Self::Identified { resource } => resource.is_valid(),
            Self::Lock { lock } => bounded(lock),
            Self::GraphLock { lock, place } => bounded(lock) && *place > 0,
        }
    }

    pub(super) fn hide_value(&mut self) {
        match self {
            Self::Identified { resource } => resource.hide_value(),
            Self::Lock { .. } | Self::GraphLock { .. } => {}
        }
    }

    pub(super) fn redact(&mut self) {
        match self {
            Self::Identified { resource } => public(resource),
            Self::Lock { lock } => close_words(lock),
            Self::GraphLock { lock, place } => {
                public(place);
                *lock = disclosure::resource_kind(lock).into();
            }
        }
    }
}

/// A mode of a lock. Some servers write several words into one, such as `X,REC_NOT_GAP`.
pub(super) fn close_words(words: &mut String) {
    let inner = words.strip_prefix('{').and_then(|words| words.strip_suffix('}')).unwrap_or(words);
    if !inner.split(',').all(is_state_word) {
        *words = REDACTED_PLACEHOLDER.into();
    }
}
