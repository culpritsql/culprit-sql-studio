//! One collector can watch a server and also some of its databases. Both polls then see the same request, and only one of
//! the two keeps an incident about it. Nothing waits for that: whoever sees a trouble first opens it.
use crate::following::is_unseen_for_long;
use culprit_model::UtcInstant;
use culprit_protocol::diagnostic_revision::TroubleOf;
use serde::Serialize;
use std::collections::BTreeMap;

/// Another target on the server of this poll. Its server proves with its own ID that it's the same one. A name doesn't.
#[derive(Clone, Debug, Serialize)]
pub struct OtherTarget<Episode> {
    /// Its last read of the same kind showed every trouble that such a read can show, and the next one isn't late.
    pub answers: bool,
    /// Its incidents that go on.
    pub open: Vec<Episode>,
}

/// What else the collector watches on the server of a poll.
#[derive(Clone, Debug, Serialize)]
pub enum OnThisServer<Episode> {
    /// The poll is of one database. `None` if nobody watches the server itself.
    Itself(Option<OtherTarget<Episode>>),
    /// The poll is of the server. Each database has the name that the server gives it.
    Databases(BTreeMap<String, OtherTarget<Episode>>),
}

impl<Episode> OnThisServer<Episode> {
    /// Whether this target opens no incident about a trouble, because another one has it or is sure to open it.
    /// `database` is where the request works. `has_it` finds an open incident about the same, and says when it was seen
    /// last.
    ///
    /// The trouble of a request stays with whoever opened it, also if that one doesn't answer for a while. A server that is
    /// too busy to answer is when most databases have the same trouble.
    ///
    /// A shortage of the server always gets the server's own incident. Until that one is open, a database has one too: the
    /// server can answer and still not show it.
    pub fn takes(
        &self,
        trouble: TroubleOf,
        database: Option<&str>,
        at: &UtcInstant,
        has_it: impl Fn(&Episode) -> Option<&UtcInstant>,
    ) -> bool {
        let is_sure_to_open_it = match (self, trouble) {
            (Self::Databases(_), TroubleOf::Server) => return false,
            (Self::Databases(all), TroubleOf::Database) => {
                database.and_then(|name| all.get(name)).is_some_and(|other| other.answers)
            }
            (Self::Itself(_), _) => false,
        };
        is_sure_to_open_it || self.who_has(at, has_it).is_some()
    }

    /// The open incident of the server in which one of this database goes on.
    pub fn at_the_server(
        &self,
        trouble: TroubleOf,
        at: &UtcInstant,
        has_it: impl Fn(&Episode) -> Option<&UtcInstant>,
    ) -> Option<&Episode> {
        match (self, trouble) {
            (Self::Itself(_), TroubleOf::Server) => self.who_has(at, has_it),
            (Self::Itself(_), TroubleOf::Database) | (Self::Databases(_), _) => None,
        }
    }

    fn who_has(&self, at: &UtcInstant, has_it: impl Fn(&Episode) -> Option<&UtcInstant>) -> Option<&Episode> {
        self.open().find(|episode| has_it(episode).is_some_and(|last_seen| !is_unseen_for_long(last_seen, at)))
    }

    /// The open incidents of all other targets.
    pub fn open(&self) -> impl Iterator<Item = &Episode> {
        self.others().flat_map(|other| &other.open)
    }

    fn others(&self) -> impl Iterator<Item = &OtherTarget<Episode>> {
        let (server, databases) = match self {
            Self::Itself(server) => (server.as_ref(), None),
            Self::Databases(all) => (None, Some(all.values())),
        };
        server.into_iter().chain(databases.into_iter().flatten())
    }
}

#[cfg(test)]
mod tests;
