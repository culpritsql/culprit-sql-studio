//! Only the authorized manifest inspection owner constructs local sanitized acquisition metadata.
use culprit_core::{
    CapturedSourceAcquisition, EngineId, HistoricalSourceOverhead, RecordedSourceAcquisition, Result, Roster,
    SourceOverheadReport,
    telemetry::{CollectionStatus, DeliveryProblem},
};

/// How a caller is using one source-overhead view.
#[derive(Debug)]
pub(crate) enum AdmitMode<'a> {
    Read,
    /// The journal binding of the saved route being scanned.
    #[cfg(feature = "collector")]
    Attach(&'a culprit_collector_host::outbox::CaptureBinding),
    /// No journal is compiled in, so an engine-less attach has nothing to match.
    #[cfg(not(feature = "collector"))]
    Attach(std::marker::PhantomData<&'a ()>),
}

#[derive(Debug)]
pub struct LocalSourceOverhead {
    pub(super) connection: String,
    pub(super) original: RecordedSourceAcquisition,
    pub(super) report: HistoricalSourceOverhead,
    pub(super) bytes_read: u64,
    /// Journal saved id and generation. The by-id lookup checks the id only, so attach reads the generation from here.
    #[cfg(feature = "collector")]
    pub(super) route: Option<culprit_collector_host::outbox::CaptureBinding>,
}
impl LocalSourceOverhead {
    pub fn connection(&self) -> &str {
        &self.connection
    }
    pub fn report(&self) -> &HistoricalSourceOverhead {
        &self.report
    }
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
    pub fn original(&self) -> Option<&CapturedSourceAcquisition> {
        match &self.original {
            RecordedSourceAcquisition::Captured { original } => Some(original),
            _ => None,
        }
    }
    /// The engine recorded on the capture. `None` means acquisition never established one.
    pub(crate) fn captured_engine(&self) -> Option<&EngineId> {
        self.original().and_then(|original| original.summary.engine.as_ref())
    }
    /// Provisional metadata is directly inspectable, but cannot enter immutable saved history.
    pub(crate) fn into_saved(self) -> Result<RecordedSourceAcquisition> {
        if let RecordedSourceAcquisition::Captured { original } = &self.original
            && !original.is_saveable()
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Ok(self.original)
    }
    pub fn measurements(&self) -> Option<&SourceOverheadReport> {
        match &self.report {
            HistoricalSourceOverhead::Available { report, .. } => Some(report),
            _ => None,
        }
    }

    pub(super) fn admit_in(&self, roster: &Roster, route_engine: Option<&EngineId>) -> Result<()> {
        self.admit(roster, route_engine, AdmitMode::Read)
    }

    #[cfg(feature = "collector")]
    pub(super) fn admit_for_scan(
        &self,
        roster: &Roster,
        route_engine: &EngineId,
        binding: &culprit_collector_host::outbox::CaptureBinding,
    ) -> Result<()> {
        self.admit(roster, Some(route_engine), AdmitMode::Attach(binding))
    }

    /// One engine rule for a view and for attaching it. Read keeps an engine-less incomplete or unavailable
    /// capture as a typed view. Attach also requires a sealed capture, and an engine-less one must be incomplete
    /// and still carry the journal binding of the route that took it.
    pub(crate) fn admit(&self, roster: &Roster, route_engine: Option<&EngineId>, mode: AdmitMode<'_>) -> Result<()> {
        let invalid = || DeliveryProblem::InvalidContract.error();
        let RecordedSourceAcquisition::Captured { original } = &self.original else {
            return if matches!(mode, AdmitMode::Read) { Ok(()) } else { Err(invalid()) };
        };
        original.summary.require_established_owner()?;
        if let Some(engine) = &original.summary.engine {
            roster.require(engine)?;
            if route_engine.is_some_and(|route| route != engine) {
                return Err(invalid());
            }
        }
        if !matches!(&mode, AdmitMode::Read) {
            if !original.is_saveable() {
                return Err(invalid());
            }
            if original.summary.engine.is_none()
                && (!matches!(&original.summary.status, CollectionStatus::Incomplete(_))
                    || !self.journal_binding_matches(&mode))
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn journal_binding_matches(&self, mode: &AdmitMode<'_>) -> bool {
        #[cfg(feature = "collector")]
        {
            let AdmitMode::Attach(current) = mode else { return false };
            self.route.as_ref() == Some(*current)
        }
        #[cfg(not(feature = "collector"))]
        {
            let _ = (self, mode);
            false
        }
    }
}

#[cfg(all(test, feature = "collector"))]
mod tests {
    use super::*;
    use culprit_collector_host::outbox::CaptureBinding;
    use culprit_core::telemetry::{
        CaptureIdentity, CaptureRevision, CollectionStatus, CollectionStop, ReadWorkSummary, digest,
    };
    use culprit_core::{
        CapturedSourceAcquisition, HistoricalSourceOverhead, RecordedSourceAcquisition, SourceAcquisitionSeal,
        SourceOverheadCaptureSummary,
    };

    fn sealed_incomplete(connection: &str, binding: CaptureBinding) -> LocalSourceOverhead {
        let original = CapturedSourceAcquisition::captured(
            digest(b"original"),
            SourceAcquisitionSeal::Sealed,
            SourceOverheadCaptureSummary {
                capture: CaptureIdentity {
                    observation_id: "a".repeat(32),
                    revision: Some(CaptureRevision {
                        outbox_id: "b".repeat(32),
                        owner_epoch: "1".into(),
                        sequence: "1".into(),
                    }),
                },
                engine: None,
                status: CollectionStatus::Incomplete(CollectionStop::SourceUnavailable),
                started_at: "2020-01-01T00:00:00Z".into(),
                finished_at: Some("2020-01-01T00:00:01Z".into()),
                source_queries: Some(7),
                read_metrics: Some(ReadWorkSummary {
                    connection_work: None,
                    native_session_work: None,
                    active_tasks: 0,
                    untracked_tasks: 7,
                    templates: vec![],
                }),
            },
        )
        .unwrap();
        LocalSourceOverhead {
            connection: connection.into(),
            bytes_read: 0,
            original: RecordedSourceAcquisition::Captured { original: Box::new(original) },
            report: HistoricalSourceOverhead::Unavailable { reason: "unused".into() },
            route: Some(binding),
        }
    }

    #[test]
    fn a_reused_connection_name_does_not_attach_an_engine_less_capture() {
        let taken = CaptureBinding { id: "saved-row".into(), generation: Some("gen-1".into()) };
        let view = sealed_incomplete("shop", taken.clone());
        let roster = culprit_portable_roster::builtin_roster();
        // Same label, later generation of that saved row.
        let reused = CaptureBinding { id: taken.id.clone(), generation: Some("gen-2".into()) };
        assert!(view.admit(&roster, None, AdmitMode::Attach(&reused)).is_err());
        // Same generation, a different saved row that reused the label.
        let other = CaptureBinding { id: "other-row".into(), generation: taken.generation.clone() };
        assert!(view.admit(&roster, None, AdmitMode::Attach(&other)).is_err());
        assert!(view.admit(&roster, None, AdmitMode::Attach(&taken)).is_ok());
        assert!(view.admit(&roster, None, AdmitMode::Read).is_ok());
    }
}
