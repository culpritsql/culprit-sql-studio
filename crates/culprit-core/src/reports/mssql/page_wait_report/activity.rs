//! Original Activity bodies qualify recorded request context independently from later task rechecks.

use crate::telemetry::NativeDataset;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::request_work::page_waits::{MAX_PAGE_WAIT_OBSERVATIONS, report::activity::Lookup};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::DiagnosticCaptureRef;

#[derive(Clone, Copy)]
pub enum PageWaitActivityEvidence<'a> {
    Focused {
        source: &'a CollectionDescription,
        original: &'a ActivityRequestFocus,
        frame: &'a ActivityFrameEvidence<'a>,
    },
    Tasks {
        source: &'a CollectionDescription,
        frame: &'a ActivityFrameEvidence<'a>,
    },
}

impl<'a> PageWaitActivityEvidence<'a> {
    /// A declared companion is an intake selector, never authentication of its header or body.
    pub fn declared_parent(source: &CollectionDescription) -> Option<DiagnosticCaptureRef> {
        source.investigation_snapshot()?.page_activity_parent()
    }

    /// The caller has already compared the supplied capture header and the declared parent.
    pub(crate) fn from_frame(source: &'a CollectionDescription, frame: &'a ActivityFrameEvidence<'a>) -> Self {
        match source.focused_page_wait() {
            Some(result) => Self::Focused { source, original: result.focus.participant(), frame },
            None => Self::Tasks { source, frame },
        }
    }

    pub fn frame(self) -> &'a ActivityFrameEvidence<'a> {
        match self {
            Self::Focused { frame, .. } | Self::Tasks { frame, .. } => frame,
        }
    }

    /// Storage authenticates the supplied capture, including an empty or partial body, before this comparison.
    pub fn validate(self) -> Result<()> {
        self.lookup().map(drop)
    }

    fn lookup(self) -> Result<Lookup<'a>> {
        let (source, original, frame) = match self {
            Self::Focused { source, original, frame } => (source, Some(original), frame),
            Self::Tasks { source, frame } => (source, None, frame),
        };
        let invalid = || CollectionStop::InvalidPage.error();
        if source.observation.snapshot_dataset()
            != Some(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)))
            || !source.observation.covers_request()
        {
            return Err(invalid());
        }
        let scope = source.investigation_snapshot().ok_or_else(invalid)?;
        scope.page_activity_lookup(source, &source.snapshot_read_context()?, original, frame)
    }

    /// Keep source membership and native receipt authentication at the capture boundary.
    /// The SQL Server owner interprets only the admitted rows and their original request.
    pub(crate) fn admit(self, pages: &[&PageWaitObservation]) -> Result<Lookup<'a>> {
        let lookup = self.lookup()?;
        if pages.len() > MAX_PAGE_WAIT_OBSERVATIONS {
            return Err(CollectionStop::InvalidPage.error());
        }
        let source = match self {
            Self::Focused { source, .. } | Self::Tasks { source, .. } => source,
        };
        let snapshot = source.observation.snapshot().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        let focused = source.focused_page_wait();
        for page in pages {
            if !snapshot.accepts(culprit_protocol::TelemetryStream::OperationalSamples, &page.source)
                || !crate::telemetry::page_wait_fits_source(page, source)
                || focused.is_some_and(|result| !result.accepts_observation(page))
                || matches!(self, Self::Focused { original, .. } if !page.matches_waiter(original))
            {
                return Err(CollectionStop::InvalidPage.error());
            }
        }
        Ok(lookup)
    }
}
