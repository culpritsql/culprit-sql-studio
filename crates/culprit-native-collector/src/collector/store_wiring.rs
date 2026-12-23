//! Crate-root wiring that composes the capture store with diagnostics, qualifications and synthesis state.
use crate::collector::outbox::repository::{CaptureTx, JournalRead};
use crate::collector::{
    capture::CaptureAdmission,
    diagnostics,
    outbox::{
        CaptureStore, Outbox,
        artifacts::{ValidatedCapture, ValidationError, ValidationResult},
        extensions::OutboxExtensions,
        qualification_types::QualificationLeases,
        repository::Capture,
    },
    synthesis,
};
use culprit_core::telemetry::{BuiltinCaptureFiles, CollectionRequest, CollectionSelection, OutboxStatus};
use culprit_model::{ErrorDetail, Result, error_detail::OutboxProblem, locate_error};
use culprit_protocol::{OutboxCaptureState, OutboxLimits};
use std::{path::Path, sync::Arc};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SynthesisPolicyState {
    Unregistered,
    Registered,
}

struct CollectorExtensions {
    qualification_leases: QualificationLeases,
    synthesis_policy: SynthesisPolicyState,
}

impl CollectorExtensions {
    fn boxed() -> Box<dyn OutboxExtensions> {
        Box::new(Self {
            qualification_leases: QualificationLeases::default(),
            synthesis_policy: SynthesisPolicyState::Unregistered,
        })
    }
}

impl OutboxExtensions for CollectorExtensions {
    fn check_host_ready(&self, conn: &JournalRead<'_>, request: &CollectionRequest) -> Result<()> {
        synthesis::store::automatic::check_host_ready(
            conn,
            self.synthesis_policy == SynthesisPolicyState::Registered,
            request,
        )
    }

    fn reserve_allowance(
        &self,
        tx: &JournalRead<'_>,
        request: &CollectionRequest,
        count: u32,
        used: u64,
        charge: u64,
        limits: &OutboxLimits,
    ) -> Result<()> {
        synthesis::store::automatic::reserve_allowance(tx, request.collection(), count, used, charge, limits)
    }

    fn verify_reservation_prerequisites(
        &mut self,
        store: &mut CaptureStore,
        request: &CollectionRequest,
    ) -> Result<()> {
        if let CollectionSelection::SourceRead { focus, execution } = &request.selection {
            store.verify_source_read_parent(focus, execution)?;
        } else if !store.authenticate_page_selection(&request.selection)?
            && let Some(focus) = request.focus()
        {
            store.verify_focus_parent(focus)?;
        }
        Ok(())
    }

    fn verify_before_commit(&mut self, store: &mut CaptureStore, validated: &ValidatedCapture) -> ValidationResult<()> {
        if validated.manifest.description.as_ref().is_some_and(|source| source.observation.is_source_read_result())
            && let Some(intent) = validated.manifest.investigation_intent()?
            && let Err(error) = store.verify_investigation_intent(intent)
        {
            // Only a durable quarantine makes a failed prerequisite terminal. A restored
            // original may have no local capture, and admission or storage may recover.
            for parent in intent.focus.references().chain(intent.shared_owner.as_deref()) {
                match store.journal.capture(&parent.capture.observation_id) {
                    Ok(capture) if capture.state == OutboxCaptureState::Quarantined => {
                        return Err(ValidationError::Artifact(locate_error!(
                            OutboxProblem::Integrity.error(),
                            "outbox.investigation.prerequisite_quarantined"
                        )));
                    }
                    Ok(_) => {}
                    Err(missing) if missing.detail == Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {}
                    Err(failure) => return Err(ValidationError::Unavailable(failure)),
                }
            }
            return Err(ValidationError::Unavailable(error));
        }
        Ok(())
    }

    fn on_capture_committed(&self, tx: &CaptureTx<'_>, capture: &Capture, validated: &ValidatedCapture) -> Result<()> {
        synthesis::store::pin_diagnostic_history_for_commit(tx, capture, validated)?;
        diagnostics::store::journal::prepare_commit(tx, capture, validated)?;
        synthesis::store::output::complete_output(tx, validated)?;
        synthesis::store::automatic::committed(tx, capture, validated)?;
        Ok(())
    }

    fn on_capture_archived(&self, tx: &CaptureTx<'_>, capture: &Capture) -> Result<()> {
        diagnostics::store::retirement::archived_capture(tx, capture)?;
        synthesis::store::archived(tx, &capture.identity.observation_id)?;
        Ok(())
    }

    fn on_capture_evicting(&self, tx: &CaptureTx<'_>, observation_id: &str) -> Result<()> {
        diagnostics::store::retirement::archived(tx, observation_id)
    }

    fn on_before_remove(&self, tx: &CaptureTx<'_>, observation_id: &str) -> Result<()> {
        synthesis::store::before_remove(tx, observation_id)
    }

    fn on_after_remove(&self, tx: &CaptureTx<'_>) -> Result<()> {
        diagnostics::store::retirement::compact(tx)
    }

    fn qualification_leases_mut(&mut self) -> Option<&mut QualificationLeases> {
        Some(&mut self.qualification_leases)
    }

    fn synthesis_registered(&self) -> bool {
        self.synthesis_policy == SynthesisPolicyState::Registered
    }

    fn set_synthesis_registered(&mut self, registered: bool) {
        self.synthesis_policy =
            if registered { SynthesisPolicyState::Registered } else { SynthesisPolicyState::Unregistered };
    }
}

#[cfg(test)]
impl crate::collector::outbox::Files {
    pub fn create(
        capture_admission: Arc<dyn CaptureAdmission<BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
    ) -> Result<Self> {
        Self::create_with_extensions(capture_admission, path, limits, CollectorExtensions::boxed())
    }

    pub(crate) fn create_remote(
        capture_admission: Arc<dyn CaptureAdmission<BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
        store_id: &str,
    ) -> Result<Self> {
        Self::create_remote_with_extensions(capture_admission, path, limits, store_id, CollectorExtensions::boxed())
    }

    pub fn open(capture_admission: Arc<dyn CaptureAdmission<BuiltinCaptureFiles>>, path: &Path) -> Result<Self> {
        Self::open_with_extensions(capture_admission, path, CollectorExtensions::boxed())
    }

    pub fn inspect(path: &Path, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        Self::inspect_with_metadata(path, limit, cursor)
    }
}

impl Outbox {
    pub fn create(
        capture_admission: Arc<dyn CaptureAdmission<BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
    ) -> Result<Self> {
        Self::create_with_extensions(capture_admission, path, limits, CollectorExtensions::boxed())
    }

    pub fn create_remote(
        capture_admission: Arc<dyn CaptureAdmission<BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
        store_id: &str,
    ) -> Result<Self> {
        Self::create_remote_with_extensions(capture_admission, path, limits, store_id, CollectorExtensions::boxed())
    }

    pub fn open(capture_admission: Arc<dyn CaptureAdmission<BuiltinCaptureFiles>>, path: &Path) -> Result<Self> {
        Self::open_with_extensions(capture_admission, path, CollectorExtensions::boxed())
    }

    pub async fn inspect(path: &Path, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        Self::inspect_with_metadata(path, limit, cursor).await
    }
}
