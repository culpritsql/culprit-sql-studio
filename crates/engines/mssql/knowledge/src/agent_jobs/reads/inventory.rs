//! A failed or cancelled observation retires its previous epoch proof.
use super::{ReadSubject, capture, unsupported};
use crate::agent_jobs::capture::AgentInventory;
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::session::{FrozenDeclaration, SqlServerSession};
use culprit_model::{Result, SharedResourceKind};
use culprit_protocol::{CollectionBudget, CollectionSubject};

pub struct Capture {
    subject: CollectionSubject,
    budget: CollectionBudget,
    host: String,
    port: u16,
    verified: bool,
}

/// The SQL Server Agent jobs of an instance.
#[derive(Clone, Copy)]
pub struct AgentJobsRequest;

impl FrozenRequest for AgentJobsRequest {
    type Capture = Capture;
    fn capture(self, Opening { subject, budget, host, port, .. }: Opening) -> Result<Capture> {
        let supported = match &subject {
            CollectionSubject::Database => true,
            CollectionSubject::Shared { resource } => resource.kind == SharedResourceKind::Instance,
            CollectionSubject::ConfiguredConnection { .. } => false,
        };
        supported.then_some(Capture { subject, budget, host, port, verified: false }).ok_or_else(unsupported)
    }
}

#[async_trait::async_trait]
impl FrozenDeclaration for Capture {
    type Frame = AgentInventory;
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<Self::Frame> {
        self.verified = false;
        let read = capture(io, ReadSubject::Selected(&self.subject), &self.budget, &self.host, self.port).await?;
        self.verified = true;
        Ok(read)
    }
    async fn verify<S: SqlServerSession>(&self, _io: &mut S) -> Result<bool> {
        Ok(self.verified)
    }
}
