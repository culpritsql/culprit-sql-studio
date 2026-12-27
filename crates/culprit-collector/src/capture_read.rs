//! Engine-independent lookup, budget, cancellation control and provisional row retention for completed captures.
use crate::capture_binding::CaptureRoute;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_model::{Error, Result, limits::OperationHandle, locate_error};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const DEFAULT_ROWS: u32 = 10_000;
const DEFAULT_BYTES: u64 = 8 * 1024 * 1024;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TIMEOUT: Duration = Duration::from_secs(300);

/// Canonical rows remain provisional until the outer manifest, file digests and journal receipt all validate.
pub const MAX_CANONICAL_ROWS: u32 = 100_000;

/// Bounded provisional row buffer for an independently verified outbox read.
pub struct CanonicalRows<R> {
    rows: Vec<(u32, R)>,
    max_rows: u32,
}

impl<R> CanonicalRows<R> {
    pub fn new(max_rows: u32) -> Self {
        Self { rows: vec![], max_rows }
    }

    pub fn retain(&mut self, row: &R, ordinal: u32) -> bool
    where
        R: Clone,
    {
        if self.rows.len() >= self.max_rows as usize || self.rows.len() >= MAX_CANONICAL_ROWS as usize {
            return false;
        }
        self.rows.push((ordinal, row.clone()));
        true
    }

    pub fn retained_rows(&self) -> usize {
        self.rows.len()
    }

    pub fn into_parts(self) -> (Vec<R>, Vec<u32>) {
        split_rows(self.rows)
    }

    pub fn drain(&mut self) -> (Vec<R>, Vec<u32>) {
        split_rows(std::mem::take(&mut self.rows))
    }
}

fn split_rows<R>(rows: Vec<(u32, R)>) -> (Vec<R>, Vec<u32>) {
    rows.into_iter().map(|(ordinal, row)| (row, ordinal)).unzip()
}

/// A trusted local lookup identifies a saved connection independently of the current revision.
#[derive(Clone, Copy, Debug)]
pub struct CompletedCaptureLookup<'a> {
    pub connection_id: &'a str,
    pub observation_id: &'a str,
}

/// An agent supplies the exact route that granted access. Aliases play no part in this comparison.
#[derive(Clone, Copy, Debug)]
pub struct ScopedCaptureLookup<'a> {
    pub route: CaptureRoute<'a>,
    pub observation_id: &'a str,
}

pub type CaptureReadAuthority = Arc<dyn Fn() -> Result<()> + Send + Sync>;

#[derive(Clone)]
pub struct CaptureLookup<'a> {
    owner: CaptureOwner<'a>,
    observation_id: &'a str,
    authority: Option<CaptureReadAuthority>,
}

#[derive(Clone, Copy, Debug)]
enum CaptureOwner<'a> {
    Local(&'a str),
    Scoped(CaptureRoute<'a>),
}

impl<'a> From<CompletedCaptureLookup<'a>> for CaptureLookup<'a> {
    fn from(lookup: CompletedCaptureLookup<'a>) -> Self {
        Self {
            owner: CaptureOwner::Local(lookup.connection_id),
            observation_id: lookup.observation_id,
            authority: None,
        }
    }
}

impl<'a> From<ScopedCaptureLookup<'a>> for CaptureLookup<'a> {
    fn from(lookup: ScopedCaptureLookup<'a>) -> Self {
        Self { owner: CaptureOwner::Scoped(lookup.route), observation_id: lookup.observation_id, authority: None }
    }
}

impl<'a> CaptureLookup<'a> {
    pub fn with_authority(mut self, authority: CaptureReadAuthority) -> Self {
        self.authority = Some(authority);
        self
    }

    pub fn observation_id(&self) -> &'a str {
        self.observation_id
    }

    pub fn validate_owner(&self, validate_local: impl FnOnce(&str) -> Result<()>) -> Result<()> {
        match self.owner {
            CaptureOwner::Local(id) => validate_local(id),
            CaptureOwner::Scoped(route) => route.validate(),
        }
    }

    pub fn into_owner_and_authority(self) -> ((String, Option<String>), Option<CaptureReadAuthority>) {
        let binding = match self.owner {
            CaptureOwner::Local(id) => (id.into(), None),
            CaptureOwner::Scoped(route) => (route.id.into(), Some(route.generation.into())),
        };
        (binding, self.authority)
    }
}

/// Independent storage-read allowance. These limits never change native collection or cost qualification.
#[derive(Clone, Copy, Debug)]
pub struct CompletedCaptureBudget {
    pub max_rows: u32,
    /// Actual manifest/artifact bytes verified, including streams not retained by this analysis.
    pub max_bytes: u64,
    pub timeout: Duration,
}

impl Default for CompletedCaptureBudget {
    fn default() -> Self {
        Self { max_rows: DEFAULT_ROWS, max_bytes: DEFAULT_BYTES, timeout: DEFAULT_TIMEOUT }
    }
}

impl CompletedCaptureBudget {
    pub fn validate(self) -> Result<Self> {
        if !(1..=MAX_CANONICAL_ROWS).contains(&self.max_rows)
            || !(1..=MAX_BYTES).contains(&self.max_bytes)
            || self.timeout.is_zero()
            || self.timeout > MAX_TIMEOUT
        {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(self)
    }
}

#[derive(Clone)]
pub enum ReadControl {
    Collection { cancellation: CancellationToken, deadline: Instant },
    Operation { operation: OperationHandle, deadline: Instant },
}

impl ReadControl {
    pub fn is_cancelled(&self) -> bool {
        match self {
            Self::Collection { cancellation, .. } => cancellation.is_cancelled(),
            Self::Operation { operation, .. } => operation.is_cancelled(),
        }
    }

    pub fn check(&self) -> Result<()> {
        match self {
            Self::Collection { cancellation, .. } if cancellation.is_cancelled() => {
                Err(locate_error!(CollectionStop::Cancelled.error()))
            }
            Self::Collection { deadline, .. } if Instant::now() >= *deadline => {
                Err(locate_error!(CollectionStop::TimedOut.error()))
            }
            Self::Operation { operation, .. } if operation.is_cancelled() => {
                Err(locate_error!(CollectionStop::Cancelled.error()))
            }
            Self::Operation { operation, deadline }
                if operation.remaining().is_zero() || Instant::now() >= *deadline =>
            {
                Err(locate_error!(CollectionStop::TimedOut.error()))
            }
            _ => Ok(()),
        }
    }

    pub async fn stopped(&self) -> Error {
        match self {
            Self::Collection { cancellation, deadline } => tokio::select! {
                biased;
                _ = cancellation.cancelled() => locate_error!(CollectionStop::Cancelled.error()),
                _ = tokio::time::sleep_until(*deadline) => locate_error!(CollectionStop::TimedOut.error()),
            },
            Self::Operation { deadline, .. } => {
                tokio::time::sleep_until(*deadline).await;
                self.check().err().unwrap_or_else(|| locate_error!(CollectionStop::TimedOut.error()))
            }
        }
    }
}

/// A completed mutation has a known durable result even if its caller stops after commit admission.
pub enum CaptureWork<T> {
    Read(T),
    Committed(T),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::with_background;

    #[tokio::test(start_paused = true)]
    async fn delivery_shutdown_reaches_active_and_late_capture_readers_without_stopping_the_next_turn() {
        let cancellation = CancellationToken::new();
        let deadline = Instant::now() + DEFAULT_TIMEOUT;
        let reader = ReadControl::Collection { cancellation: cancellation.clone(), deadline };
        let active = reader.clone();
        let (started, ready) = tokio::sync::oneshot::channel();
        let source = async {
            active.check()?;
            started.send(()).unwrap();
            Ok::<_, Error>(CollectionStop::from_error(&active.stopped().await))
        };
        let delivery = async {
            ready.await.unwrap();
            Ok(())
        };

        assert_eq!(with_background(&cancellation, source, delivery).await.unwrap(), CollectionStop::Cancelled);
        let late = reader.clone();
        assert!(late.is_cancelled());
        tokio::time::advance(DEFAULT_TIMEOUT).await;
        assert_eq!(CollectionStop::from_error(&late.check().unwrap_err()), CollectionStop::Cancelled);
        assert_eq!(CollectionStop::from_error(&late.stopped().await), CollectionStop::Cancelled);

        let next = ReadControl::Collection {
            cancellation: CancellationToken::new(),
            deadline: Instant::now() + DEFAULT_TIMEOUT,
        };
        next.check().unwrap();
        assert_eq!(CollectionStop::from_error(&next.stopped().await), CollectionStop::TimedOut);
    }
}
