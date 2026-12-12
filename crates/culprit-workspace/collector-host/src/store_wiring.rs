//! Crate-root wiring that composes the capture store with diagnostics, qualifications and synthesis state.
use crate::{
    capture::CaptureAdmission,
    diagnostics,
    outbox::{
        CaptureStore, Outbox,
        artifacts::ValidatedCapture,
        extensions::{MetadataBytesFn, OutboxExtensions},
        qualification_types::QualificationLeases,
        repository::Capture,
    },
    qualifications, synthesis,
};
use culprit_core::telemetry::{
    BuiltinCaptureFiles, CollectionRequest, CollectionSelection, OutboxLimits, OutboxProblem, OutboxStatus,
};
use culprit_model::{Result, locate_error};
use rusqlite::{Connection, Transaction};
use std::{path::Path, sync::Arc};

const SCHEMAS: &[&str] = &[
    diagnostics::store::journal::SCHEMA,
    qualifications::journal::SCHEMA,
    synthesis::store::output::SCHEMA,
    synthesis::store::automatic::SCHEMA,
];

fn extension_metadata_bytes(conn: &Connection) -> Result<u64> {
    let synthesis_bytes = synthesis::store::charged_bytes(conn)?;
    diagnostics::store::journal::charged_bytes(conn)?
        .checked_add(qualifications::journal::charged_bytes(conn)?)
        .and_then(|bytes| bytes.checked_add(synthesis_bytes))
        .ok_or_else(|| locate_error!(OutboxProblem::Capacity.error()))
}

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
    fn schemas(&self) -> &'static [&'static str] {
        SCHEMAS
    }

    fn metadata_bytes_fn(&self) -> MetadataBytesFn {
        extension_metadata_bytes
    }

    fn check_host_ready(&self, conn: &Connection, request: &CollectionRequest) -> Result<()> {
        synthesis::store::automatic::check_host_ready(
            conn,
            self.synthesis_policy == SynthesisPolicyState::Registered,
            request,
        )
    }

    fn reserve_allowance(
        &self,
        tx: &Transaction<'_>,
        request: &CollectionRequest,
        count: u32,
        used: u64,
        charge: u64,
        limits: &OutboxLimits,
    ) -> Result<()> {
        synthesis::store::automatic::reserve_allowance(tx, request, count, used, charge, limits)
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

    fn verify_before_commit(&mut self, store: &mut CaptureStore, validated: &ValidatedCapture) -> Result<()> {
        if validated.manifest.description.as_ref().is_some_and(|source| source.observation.is_source_read_result())
            && let Some(intent) = validated.manifest.investigation_intent()?
        {
            // Authenticate both exact originals before the queue/pin/Ready transaction becomes visible.
            store.verify_investigation_intent(&intent)?;
        }
        Ok(())
    }

    fn on_capture_committed(
        &self,
        tx: &Transaction<'_>,
        capture: &Capture,
        validated: &ValidatedCapture,
        total_metadata_bytes: MetadataBytesFn,
    ) -> Result<()> {
        synthesis::store::pin_diagnostic_history_for_commit(tx, capture, validated)?;
        diagnostics::store::journal::prepare_commit(tx, capture, validated, total_metadata_bytes)?;
        synthesis::store::output::complete_output(tx, validated)?;
        synthesis::store::automatic::committed(tx, capture, validated)?;
        Ok(())
    }

    fn on_capture_archived(&self, tx: &Transaction<'_>, capture: &Capture) -> Result<()> {
        diagnostics::store::retirement::archived_capture(tx, capture)?;
        synthesis::store::automatic::archived(tx, &capture.identity.observation_id)?;
        Ok(())
    }

    fn on_capture_evicting(&self, tx: &Transaction<'_>, observation_id: &str) -> Result<()> {
        diagnostics::store::retirement::archived(tx, observation_id)
    }

    fn on_before_remove(&self, tx: &Transaction<'_>, observation_id: &str) -> Result<()> {
        synthesis::store::automatic::before_remove(tx, observation_id)
    }

    fn on_after_remove(&self, tx: &Transaction<'_>) -> Result<()> {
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
impl crate::outbox::Files {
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
        Self::inspect_with_metadata(path, limit, cursor, extension_metadata_bytes)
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
        Self::inspect_with_metadata(path, limit, cursor, extension_metadata_bytes).await
    }
}
