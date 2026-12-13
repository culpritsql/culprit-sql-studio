//! A failed or cancelled observation retires its previous epoch proof.
use super::{ReadSubject, capture, unsupported};
use crate::agent_jobs::capture::AgentInventory;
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

impl Capture {
    pub fn new(subject: &CollectionSubject, budget: CollectionBudget, host: String, port: u16) -> Result<Self> {
        let supported = match subject {
            CollectionSubject::Database => true,
            CollectionSubject::Shared { resource } => resource.kind == SharedResourceKind::Instance,
            CollectionSubject::ConfiguredConnection { .. } => false,
        };
        if !supported {
            return Err(unsupported());
        }
        Ok(Self { subject: subject.clone(), budget, host, port, verified: false })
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
