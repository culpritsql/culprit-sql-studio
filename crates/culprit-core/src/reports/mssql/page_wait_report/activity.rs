//! Original Activity bodies qualify recorded request context independently from later task rechecks.

use crate::telemetry::CapturedActivity;
use crate::telemetry::NativeDataset;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::{ActivityScopeBasis, error_detail::CollectionStop, time::ObservationBounds};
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
        match &source.observation {
            SourceObservation::Snapshot {
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. })),
                ..
            } => Some(result.focus.participant().parent.capture_ref()),
            SourceObservation::Snapshot {
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                        original_activity,
                        ..
                    })),
                ..
            } => original_activity.clone(),
            _ => None,
        }
    }

    pub fn frame(self) -> &'a ActivityFrameEvidence<'a> {
        match self {
            Self::Focused { frame, .. } | Self::Tasks { frame, .. } => frame,
        }
    }

    /// Storage authenticates the supplied capture, including an empty or partial body, before this comparison.
    pub fn validate(self) -> Result<()> {
        match self {
            Self::Focused { source, original, frame } => validate_focused(source, original, frame),
            Self::Tasks { source, frame } => validate_tasks(source, frame),
        }
    }

    /// Keep source membership and native receipt authentication at the capture boundary.
    /// The SQL Server owner interprets only the admitted rows and their original request.
    pub(crate) fn admit(self, pages: &[&PageWaitObservation]) -> Result<Lookup<'a>> {
        self.validate()?;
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
        Ok(match self {
            Self::Focused { original, .. } => Lookup::Focused {
                waiter: &original.original.key,
                resource: focused.map(|result| &result.focus.resource),
            },
            Self::Tasks { .. } => Lookup::Tasks,
        })
    }
}

fn validate_tasks(source: &CollectionDescription, frame: &ActivityFrameEvidence<'_>) -> Result<()> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                original_activity: Some(original),
                ..
            })),
    } = &source.observation
    else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let context = source.snapshot_read_context()?;
    if !original.is_valid()
        || snapshot.dataset != SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets))
        || source.target.engine() != culprit_portable_roster::engine_ids::MSSQL
        || source.target.database().is_none()
        || !source.observation.covers_request()
        || frame.source().captured_range()?.scope_id != original.source_scope_id
        || frame.capture_ref().is_some_and(|actual| &actual != original)
        || !context.matches_earlier_scope(&frame.context())
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(())
}

fn validate_focused(
    source: &CollectionDescription,
    original: &ActivityRequestFocus,
    frame: &ActivityFrameEvidence<'_>,
) -> Result<()> {
    let snapshot = source.observation.snapshot().ok_or_else(|| CollectionStop::InvalidPage.error())?;
    if snapshot.dataset != SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets))
        || original.original.scope != ActivityScopeBasis::RequestDatabase
        || !source.observation.covers_request()
        || !original.matches_capture_scope(source)
        || ObservationBounds::new(&original.original_observed_at, &snapshot.observed_until).is_none()
        || !original.matches_parent(frame.source(), &original.original, &original.parent)
        || frame.capture_ref().is_some_and(|capture| capture != original.parent.capture_ref())
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. })),
        ..
    } = &source.observation
    {
        let bounds = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
            .ok_or_else(|| CollectionStop::InvalidPage.error())?;
        if result.focus.participant() != original
            || !bounds.contains(&result.observed_from)
            || !bounds.contains(&result.observed_until)
        {
            return Err(CollectionStop::InvalidPage.error());
        }
    }
    match frame.row(&original.original.key) {
        Some(row)
            if !row
                .reference
                .is_some_and(|reference| original.matches_parent(frame.source(), row.observation, reference)) =>
        {
            Err(CollectionStop::InvalidPage.error())
        }
        None if frame.read_complete() => Err(CollectionStop::InvalidPage.error()),
        Some(_) => Ok(()),
        None => validate_missing_original_copy(original, frame),
    }
}

fn validate_missing_original_copy(original: &ActivityRequestFocus, frame: &ActivityFrameEvidence<'_>) -> Result<()> {
    let reference = &original.parent;
    if reference.row_ordinal >= frame.native().observations {
        return Err(CollectionStop::InvalidPage.error());
    }
    // Only check that the supplied copy is consistent with its declared receipt. It does not become a native
    // observation, authenticate an unread position, or permit owner context when the original row is absent.
    reference.validate_canonical_record(frame.source(), &TelemetryRecord::from(original.original.clone()))
}
