//! Check the original profile before work and again before releasing the result of an await.
//! The held reader always owns shutdown, including when its approval has been withdrawn.
use super::{NativeProfileApproval, NativeProfileGuard, changed};
use culprit_model::{Result, error::StoppedRead, locate_error};
pub use culprit_protocol::ProfileDomain;
use culprit_protocol::{CaptureSource, CollectionReadFields, SourceShutdown, TelemetryStream};
use std::sync::Arc;

enum Authority {
    Registration(Arc<dyn NativeProfileApproval>),
    Native(NativeProfileGuard),
}

impl Authority {
    fn active(&self) -> Result<()> {
        match self {
            Self::Registration(profile) => profile.approval_is_active().then_some(()).ok_or_else(changed),
            Self::Native(guard) => guard.ensure_active(),
        }
    }

    fn start(&self) -> Result<()> {
        match self {
            Self::Registration(_) => self.active(),
            Self::Native(guard) => guard.ensure_unbound(),
        }
    }

    fn ready(&self) -> Result<()> {
        match self {
            Self::Registration(_) => self.active(),
            Self::Native(guard) => guard.checked_binding().map(|_| ()),
        }
    }
}

struct ProfileSource<D: ProfileDomain> {
    inner: Box<dyn CaptureSource<D>>,
    authority: Authority,
}

pub(super) fn watch_approval<D: ProfileDomain>(
    inner: Box<dyn CaptureSource<D>>,
    profile: Arc<dyn NativeProfileApproval>,
) -> Box<dyn CaptureSource<D>> {
    Box::new(ProfileSource { inner, authority: Authority::Registration(profile) })
}

/// Keep the same guard as the held native reader. Ordinary reads have no profile.
pub fn bind_profiled_source<D: ProfileDomain>(
    inner: impl CaptureSource<D> + 'static,
    guard: Option<NativeProfileGuard>,
) -> Box<dyn CaptureSource<D>> {
    let inner: Box<dyn CaptureSource<D>> = Box::new(inner);
    match guard {
        Some(guard) => Box::new(ProfileSource { inner, authority: Authority::Native(guard) }),
        None => inner,
    }
}

#[async_trait::async_trait]
impl<D: ProfileDomain> CaptureSource<D> for ProfileSource<D> {
    async fn describe(&mut self) -> Result<D::Description> {
        self.authority.start()?;
        let description = self.inner.describe().await?;
        match &self.authority {
            Authority::Registration(_) => self.authority.active()?,
            Authority::Native(guard) => {
                let context = D::original_execution(&description, guard.bound());
                let context = context.map_err(|error| locate_error!(error, "capture.context.known"))?;
                guard.bind_described(&context, D::unplaced(&description))?;
            }
        }
        Ok(description)
    }

    fn query_count(&self) -> u32 {
        self.inner.query_count()
    }

    fn read_metrics(&self) -> Option<D::ReadMetrics> {
        self.inner.read_metrics()
    }

    fn stopped_read(&self) -> Option<StoppedRead> {
        self.inner.stopped_read()
    }

    async fn read_page(
        &mut self,
        stream: TelemetryStream,
        cursor: Option<&str>,
    ) -> Result<CollectionReadFields<D::Row, String>> {
        self.authority.ready()?;
        let page = self.inner.read_page(stream, cursor).await?;
        self.authority.ready()?;
        Ok(page)
    }

    async fn finish(&mut self) -> Result<D::Completion> {
        self.authority.ready()?;
        let completion = self.inner.finish().await?;
        match &self.authority {
            Authority::Registration(_) => self.authority.active()?,
            Authority::Native(guard) => {
                let initial = guard.checked_binding()?;
                if let Some(final_context) = D::verified_execution(&completion, initial) {
                    guard.verify_final(final_context, guard.observed_generation())?;
                }
            }
        }
        Ok(completion)
    }

    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}
