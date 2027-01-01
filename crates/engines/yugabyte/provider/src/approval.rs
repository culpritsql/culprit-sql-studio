//! The approval of a read that the collector starts by itself, kept as long as its session.
use culprit_model::releases::Releases;
use culprit_pgwire_host::{Connector, ReadSession};
use culprit_protocol::{CollectionBudget, text_query::ReadBinding};
use culprit_read::NativeProfileGuard;
use culprit_yugabyte_knowledge::reads::approval::Approval;

/// A read that somebody asked for has none.
#[derive(Clone, Default)]
pub struct ReadApproval {
    guard: Option<NativeProfileGuard>,
    releases: Option<Releases>,
}

impl ReadApproval {
    pub fn new(guard: NativeProfileGuard, releases: Option<Releases>) -> Self {
        Self { guard: Some(guard), releases }
    }

    /// Whether the collector starts the read by itself.
    pub fn is_given(&self) -> bool {
        self.guard.is_some()
    }

    pub(crate) fn guard(&self) -> Option<&NativeProfileGuard> {
        self.guard.as_ref()
    }

    pub(crate) fn rules(&self) -> Approval<'_> {
        Approval { guard: self.guard().map(|guard| guard as &dyn ReadBinding), releases: self.releases }
    }

    pub(crate) fn session(&self, connector: Connector, budget: CollectionBudget) -> ReadSession {
        let session = ReadSession::new(connector, budget);
        match &self.guard {
            Some(guard) => session.with_profile(guard.clone()),
            None => session,
        }
    }
}
