//! Declared time range and history completeness are independent of file framing.
use super::*;

pub(super) struct ObservationRange {
    pub range: TelemetryRange,
    pub sample_is_capture_local: bool,
}

impl<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
where
    Fact: SampleScope + SnapshotProof<Dataset>,
    Blocking: BlockingReceipt,
    Request: RequestReceipt<Dataset, Profile>,
    Scope: DiagnosticScopeKey,
{
    pub fn range(&self) -> Result<TelemetryRange> {
        Ok(self.observation_range()?.range)
    }

    /// Keep the native sample qualification with the range that established it.
    pub(super) fn observation_range(&self) -> Result<ObservationRange> {
        let mut sample_is_capture_local = false;
        let range = match self {
            Self::QueryHistory(history) => TelemetryRange::NativeInterval { interval: history.interval.clone() },
            Self::SampleHistory { header, scope } => {
                sample_is_capture_local = match scope {
                    Some(scope) => scope.sample_proof(header).ok_or_else(crate::invalid_page)?.capture_local(),
                    None if matches!(header, SampleHistoryHeader::Retained(_)) => false,
                    None => return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
                };
                TelemetryRange::TimeWindow { from: header.from().to_owned(), until: header.until().to_owned() }
            }
            Self::EventHistory { history, scope } => {
                if scope.is_some() {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
                TelemetryRange::TimeWindow { from: history.from.clone(), until: history.until.clone() }
            }
            Self::Activity { header: None, .. } => TelemetryRange::Current,
            Self::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
                TelemetryRange::Focused { key: result.focus_key()? }
            }
            Self::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(header)), .. }
            | Self::PagedSnapshot { header: Some(PagedCaptureHeader::SourceRead(header)), .. }
            | Self::Activity { header: Some(ActivityCaptureHeader::SourceRead(header)), .. } => {
                TelemetryRange::Focused { key: header.focus_key.clone() }
            }

            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { result, .. })),
                scope: None,
            } => match result.focus_key()? {
                Some(key) => TelemetryRange::Focused { key },
                None => TelemetryRange::TimeWindow {
                    from: snapshot.observed_from.clone(),
                    until: snapshot.observed_until.clone(),
                },
            },
            Self::Diagnostics(description) => TelemetryRange::Focused { key: description.work_key()? },
            Self::DerivedDiagnosis(description) => TelemetryRange::Focused { key: description.analysis_id.clone() },
            Self::CollectorConnection(description) => {
                TelemetryRange::Focused { key: description.snapshot_sha256.clone() }
            }
            Self::Snapshot { header: None, scope: Some(scope), .. } => match scope.scope_focus_key()? {
                Some(key) => TelemetryRange::Focused { key },
                None => TelemetryRange::Current,
            },
            Self::Snapshot { header: Some(_), scope: Some(_), .. } => {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            Self::Snapshot { .. } | Self::PagedSnapshot { .. } => TelemetryRange::Current,
        };
        Ok(ObservationRange { range, sample_is_capture_local })
    }
}

impl<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
{
    fn bound_sample_header(&self) -> Option<&SampleHistoryHeader>
    where
        Fact: SampleScope,
    {
        match self {
            Self::SampleHistory { header: header @ SampleHistoryHeader::Retained(_), scope: None } => Some(header),
            Self::SampleHistory { header, scope: Some(scope) }
                if scope.sample_proof(header).is_some_and(|history| history.is_valid()) =>
            {
                Some(header)
            }
            _ => None,
        }
    }

    pub fn accepts_sample(&self, at: &str) -> bool
    where
        Fact: SampleScope,
    {
        self.bound_sample_header().is_some_and(|header| header.accepts_sample(at))
    }

    /// Whether a scheduler can advance past this read, independent of native publication freshness.
    pub fn can_advance_history_window(&self) -> bool
    where
        Fact: SampleScope,
    {
        matches!(self, Self::EventHistory { scope: None, .. })
            || self.bound_sample_header().is_some_and(SampleHistoryHeader::can_advance_history_window)
    }

    pub fn native_coverage_state(&self) -> Result<Option<culprit_model::coverage::SourceState>>
    where
        Fact: SampleScope,
    {
        match self {
            Self::EventHistory { history, scope: None } if history.unavailable_error.is_some() => {
                Ok(Some(culprit_model::coverage::SourceState::Unavailable))
            }
            Self::EventHistory { scope: Some(_), .. } => {
                Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
            }
            Self::SampleHistory { header: SampleHistoryHeader::BoundedSource { .. }, scope: None } => {
                Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
            }
            Self::SampleHistory { header, scope: Some(scope) } => scope
                .sample_proof(header)
                .ok_or_else(|| CollectionStop::InvalidPage.error())?
                .coverage_state()
                .map(Some),
            _ => self.snapshot().map(StateSnapshotDescription::coverage_state).transpose(),
        }
    }
}
