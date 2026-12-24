//! Only the authorized manifest inspection owner constructs local sanitized acquisition metadata.
use culprit_core::{
    CapturedSourceAcquisition, HistoricalSourceOverhead, RecordedSourceAcquisition, SourceOverheadReport,
};
use culprit_model::{EngineId, Roster, error::Result};
#[cfg(feature = "collector")]
use {culprit_model::error_detail::DeliveryProblem, culprit_protocol::CollectionStatus};

#[derive(Debug)]
pub struct LocalSourceOverhead {
    pub(super) connection: String,
    pub(super) original: RecordedSourceAcquisition,
    pub(super) report: HistoricalSourceOverhead,
    pub(super) bytes_read: u64,
    /// Saved association authenticated alongside the inspected manifest.
    #[cfg(feature = "collector")]
    pub(super) route: Option<culprit_native_collector::collector::outbox::CaptureBinding>,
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
            RecordedSourceAcquisition::Captured { read: original } => Some(original),
            _ => None,
        }
    }
    /// The engine recorded on the capture. `None` means acquisition never established one.
    pub(crate) fn captured_engine(&self) -> Option<&EngineId> {
        self.original().and_then(|original| original.summary.engine.as_ref())
    }
    #[cfg(feature = "collector")]
    pub(crate) fn into_original(self) -> Result<Box<CapturedSourceAcquisition>> {
        match self.original {
            RecordedSourceAcquisition::Captured { read: original } => Ok(original),
            _ => Err(DeliveryProblem::InvalidContract.error()),
        }
    }

    pub fn measurements(&self) -> Option<&SourceOverheadReport> {
        match &self.report {
            HistoricalSourceOverhead::Available { report, .. } => Some(report),
            _ => None,
        }
    }

    pub(super) fn admit_in(&self, roster: &Roster, route_engine: Option<&EngineId>) -> Result<()> {
        let Some(original) = self.original() else { return Ok(()) };
        original.summary.require_established_owner()?;
        if let Some(engine) = &original.summary.engine {
            super::require_owner(engine, roster, route_engine)?;
        }
        Ok(())
    }

    /// A manifest inspection can yield incomplete or provisional metadata. Only a sealed original
    /// on the verified scan route can enter history, even when acquisition never established an engine.
    #[cfg(feature = "collector")]
    pub(super) fn require_attachment(
        &self,
        binding: &culprit_native_collector::collector::outbox::CaptureBinding,
    ) -> Result<()> {
        let invalid = || DeliveryProblem::InvalidContract.error();
        let original = self.original().ok_or_else(invalid)?;
        if binding.generation.is_none()
            || self.route.as_ref() != Some(binding)
            || !original.is_saveable()
            || (original.summary.engine.is_none()
                && !matches!(&original.summary.status, CollectionStatus::Incomplete(_)))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "collector"))]
mod tests {
    use super::*;
    use culprit_core::telemetry::ReadWorkSummary;
    use culprit_core::{
        CapturedSourceAcquisition, HistoricalSourceOverhead, RecordedSourceAcquisition, SourceAcquisitionSeal,
        SourceOverheadCaptureSummary,
    };
    use culprit_model::{CaptureIdentity, CaptureRevision, error_detail::CollectionStop, plan::digest};
    use culprit_native_collector::collector::outbox::CaptureBinding;
    use culprit_protocol::CollectionStatus;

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
            original: RecordedSourceAcquisition::Captured { read: Box::new(original) },
            report: HistoricalSourceOverhead::Unavailable {
                reason: culprit_model::i18n::ReportText::display_only("unused"),
            },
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
        assert!(view.require_attachment(&reused).is_err());
        // Same generation, a different saved row that reused the label.
        let other = CaptureBinding { id: "other-row".into(), generation: taken.generation.clone() };
        assert!(view.require_attachment(&other).is_err());
        assert!(view.require_attachment(&taken).is_ok());
        assert!(view.admit_in(&roster, None).is_ok());
    }
}
