//! A host that keeps no row of its own, for rules that read the rows of a saved capture.
use crate::activity::{locks::MssqlActivityLock, session_context::MssqlSessionContext};
use culprit_protocol::{
    ObservedSample,
    own_rows::{HostRow, SharedBody, StoredRow},
};

/// It only names the host's types inside the facts. Nobody can make such a row.
#[derive(Clone, Copy, PartialEq)]
pub enum NoRow {}

impl StoredRow for NoRow {
    fn sample(&self) -> ObservedSample<'_> {
        match *self {}
    }
    fn is_valid(&self) -> bool {
        match *self {}
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        match *self {}
    }
}

impl HostRow for NoRow {
    type Session = MssqlSessionContext;
    type Lock = MssqlActivityLock;
    type Source = ();
    fn rename(&mut self, _: String) {
        match *self {}
    }
}
