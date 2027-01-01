//! What a read that the collector starts by itself has to keep to: an approval that still holds, the releases that it
//! covers, and one session on one node.
use super::{native::metadata::Metadata, servers};
use crate::probe::Identity;
use culprit_model::{Result, releases::Releases};
use culprit_protocol::{
    CollectionStop, NativeReadContext,
    text_query::{QueryRead, ReadBinding},
};
use std::borrow::Borrow;

/// A read that somebody asked for has neither part.
#[derive(Clone, Copy, Default)]
pub struct Approval<'a> {
    pub guard: Option<&'a dyn ReadBinding>,
    pub releases: Option<Releases>,
}

impl Approval<'_> {
    pub(super) fn ensure_active(&self) -> Result<()> {
        self.guard.map_or(Ok(()), |guard| guard.ensure_active())
    }

    /// Comes before every question except the one who the server is. A node that doesn't name itself can't be told from
    /// the next one behind the same address.
    pub(super) fn admit<Server: Borrow<Identity>>(
        &self,
        reader: &impl QueryRead,
        server: &Metadata<Server>,
    ) -> Result<()> {
        servers::admit(self.releases, &server.probe.borrow().version)?;
        let Some(guard) = self.guard else { return Ok(()) };
        let node =
            server.named()?.completed_action_context(server).ok_or_else(|| CollectionStop::SourceChanged.error())?;
        guard.bind_native(&node, reader.connection_generation())
    }

    /// The same node, the same session, and the approval still holds.
    pub(super) fn complete(&self, reader: &impl QueryRead, node: &NativeReadContext) -> Result<()> {
        self.guard.map_or(Ok(()), |guard| guard.verify_final(node, reader.connection_generation()))
    }

    /// The same for a read that begins and ends with the question who the server is.
    pub(super) fn complete_read<Server: Borrow<Identity>>(
        &self,
        reader: &impl QueryRead,
        before: &Metadata<Server>,
        after: &Metadata<Server>,
    ) -> Result<()> {
        if self.guard.is_none() {
            return Ok(());
        }
        let node = before.completed_action_context(after).ok_or_else(|| CollectionStop::SourceChanged.error())?;
        self.complete(reader, &node)
    }
}
