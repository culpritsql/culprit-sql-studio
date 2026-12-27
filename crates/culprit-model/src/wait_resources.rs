//! Native resources a request was observed waiting on. Ownership is separate evidence.
use crate::{LocalizedText, NativeIdentity, cause::CauseSubject};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_IDENTIFIED_WAIT_RESOURCES: usize = 64;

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
///
/// A server can name a locked row by a hash of its key, or an application's lock by a hash of what the application chose. No
/// secret is in it, so whoever tries values finds the right one. Such a name is a [`NativeIdentity::withheld`]: a reader
/// without the originals gets the kind of the lock and the numbers of its database and object, and can still tell two rows
/// of one answer apart.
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reader_tells_two_locked_rows_apart_and_learns_the_key_of_neither() {
        let row = |hash: &str| ObservedWaitResource {
            kind: WaitResourceKind::DataLock,
            native: NativeIdentity::withheld("KEY: 5:72057594043432960", format!("KEY: 5:72057594043432960 ({hash})")),
        };
        let (one, other) = (row("8194443284a0"), row("61a06abd401c"));
        assert!(one.is_valid() && one != other);
        let shown =
            |rows: &[&ObservedWaitResource]| crate::advice_sql::for_any_reader(|| serde_json::to_string(rows).unwrap());
        assert_eq!(shown(&[&one]), shown(&[&other]), "nothing to test a guess on");
        let both = shown(&[&one, &other, &one]);
        assert_eq!(both.matches("KEY: 5:72057594043432960").count(), 3);
        assert_eq!((both.matches("withheld-1").count(), both.matches("withheld-2").count()), (2, 1), "{both}");
        // Whoever makes an ID of it names both rows alike, so the ID of a question has to say which session asked.
        assert_eq!(crate::Digest::id(&one).unwrap(), crate::Digest::id(&other).unwrap());
        assert_ne!(crate::Digest::json(&one).unwrap(), crate::Digest::json(&other).unwrap());
    }
}

/// Something that several sessions can wait for at once.
#[derive(Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SharedThing {
    /// It has the same name in each poll.
    pub subject: CauseSubject,
    /// What a reader calls it.
    pub name: LocalizedText,
    /// What it's for, or what it takes to find that out.
    pub about: Option<LocalizedText>,
    /// What to change, if its name already says it.
    pub advice: Option<LocalizedText>,
    /// It belongs to the server, so the sessions of all its databases wait for the same one.
    pub of_the_server: bool,
}

/// In how many hours of a day many sessions waited for the same thing at once.
#[derive(Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct RepeatedWait {
    pub thing: SharedThing,
    pub hours: u16,
    pub of: u16,
    pub most_at_once: u32,
    /// The application that most of them came from in more than half of these hours, and in how many.
    pub mostly: Option<(String, u16)>,
}
