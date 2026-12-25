//! Native resources a request was observed waiting on. Ownership is separate evidence.
use crate::NativeIdentity;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_IDENTIFIED_WAIT_RESOURCES: usize = 64;

/// A hash that the server made from a value, such as the key of a locked row or the name that an application gave its lock.
/// It has no secret, so whoever tries values finds the right one. It stays where the operator keeps the evidence, because
/// nothing else tells two locked rows apart from one poll to the next.
pub const VALUE_HASH: &str = "value_hash";

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum WaitResourceKind {
    MemoryPage,
    PageIo,
    DataLock,
}

/// Native identities are local to their source and observation, not global warehouse resource IDs.
/// This identifies what the request waited on; it does not identify a resource owner or prove a root cause.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ObservedWaitResource {
    pub kind: WaitResourceKind,
    pub native: NativeIdentity,
}
impl ObservedWaitResource {
    pub fn is_valid(&self) -> bool {
        self.native.is_valid()
    }

    /// For everybody who may not see values. The kind of the lock and the numbers of its database and object stay.
    pub fn hide_value(&mut self) {
        self.native.qualifiers.remove(VALUE_HASH);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_locked_rows_are_told_apart_only_by_whoever_may_see_values() {
        let row = |hash: &str| ObservedWaitResource {
            kind: WaitResourceKind::DataLock,
            native: NativeIdentity::new("KEY: 5:72057594043432960").qualified(VALUE_HASH, hash),
        };
        let (mut one, mut other) = (row("8194443284a0"), row("61a06abd401c"));
        assert!(one.is_valid() && one != other);
        one.hide_value();
        other.hide_value();
        assert_eq!(one, other);
        assert_eq!(one.native, NativeIdentity::new("KEY: 5:72057594043432960"));
    }
}
