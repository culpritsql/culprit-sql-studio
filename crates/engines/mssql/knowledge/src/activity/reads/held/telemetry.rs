//! A frozen slice of activity and its final proof share one held reader.
pub mod statements;
use super::ActivityReader;
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::SourceShutdown;

#[async_trait::async_trait]
pub trait HeldRequest: Send + Sync {
    type Frame: Send;
    type Proof: Send + Sync;

    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)>;

    /// A self-contained point already includes final authority. Other families recheck the same owner.
    async fn verify<S: SqlServerSession>(
        &self,
        _reader: &mut ActivityReader<S>,
        proof: Option<&Self::Proof>,
    ) -> Result<bool> {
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
        self.request.verify(&mut self.reader, self.original.as_ref()).await
    }
    pub async fn close(&mut self) -> SourceShutdown {
        self.original = None;
        self.reader.close().await
    }
}
