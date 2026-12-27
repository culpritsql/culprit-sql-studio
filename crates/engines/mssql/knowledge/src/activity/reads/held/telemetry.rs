//! A frozen slice of activity and its final proof share one held reader.
pub mod blocking_statements;
pub mod pages;
pub mod participants;
pub mod recovery;
pub mod resources;
pub mod statements;
use super::ActivityReader;
use crate::activity::profile::ActivityBinding;
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::SourceShutdown;

#[async_trait::async_trait]
pub trait HeldRequest: Send + Sync {
    type Frame: Send;
    type Proof: HeldProof;

    /// A read that proves its source before it reads anything else there takes the approval, and binds it at that
    /// point. The approval of the others is bound once they are described.
    fn approved(self, _approval: &ActivityBinding) -> Self
    where
        Self: Sized,
    {
        self
    }

    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)>;
}

/// The proof type determines how this family confirms the captured observation.
#[async_trait::async_trait]
pub trait HeldProof: Sized + Send + Sync {
    async fn verify<S: SqlServerSession>(proof: Option<&Self>, reader: &mut ActivityReader<S>) -> Result<bool>;
}

/// A self-contained point already includes final authority.
#[async_trait::async_trait]
impl HeldProof for () {
    async fn verify<S: SqlServerSession>(proof: Option<&Self>, _reader: &mut ActivityReader<S>) -> Result<bool> {
        Ok(proof.is_some())
    }
}

/// Clear the previous observation before admission. A failed or cancelled retry cannot authorize publication.
pub struct HeldCapture<S, D: HeldRequest> {
    reader: ActivityReader<S>,
    request: D,
    original: Option<D::Proof>,
}

impl<S: SqlServerSession, D: HeldRequest> HeldCapture<S, D> {
    pub fn new(reader: ActivityReader<S>, request: D) -> Self {
        Self { reader, request, original: None }
    }
    pub fn session(&self) -> &S {
        self.reader.session()
    }
    pub async fn observe(&mut self) -> Result<D::Frame> {
        self.original = None;
        let (frame, proof) = self.request.observe(&mut self.reader).await?;
        self.original = Some(proof);
        Ok(frame)
    }
    pub async fn verify(&mut self) -> Result<bool> {
        let proof = self.original.take();
        let confirmed = D::Proof::verify(proof.as_ref(), &mut self.reader).await?;
        if confirmed {
            self.original = proof;
        }
        Ok(confirmed)
    }
    pub async fn close(&mut self) -> SourceShutdown {
        self.original = None;
        self.reader.close().await
    }
}
