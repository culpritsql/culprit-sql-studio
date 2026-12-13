//! Authenticated originals bring their owner's one-shot append operation to the settled scan.
//! Both journal lookup paths validate before provider acquisition. The private snapshot is discarded
//! on any attachment failure, so an incomplete set cannot reach analysis or persistence.

pub(crate) mod mssql;
pub(super) mod mysql;
mod source_acquisition;

use crate::{LocalCapturedAnalysis, collector::outbox::CompletedSnapshot};
use culprit_core::{SnapshotDraft as Snapshot, telemetry::CapturedOperationalRead};
use culprit_model::{
    EngineId, ResolvedEngine, engine_access::EngineAccess, error::Result, error_detail::DeliveryProblem,
};

/// The original capture a scan may attach. A report-only analysis cannot enter this route.
#[derive(Clone, Copy, Debug)]
pub struct ScanAttachment {
    analysis: crate::LocalCaptureAnalysisKind,
    evidence: fn(LocalCapturedAnalysis, ResolvedEngine) -> Result<CapturedScanEvidence>,
}

impl ScanAttachment {
    const fn new(
        analysis: crate::LocalCaptureAnalysisKind,
        evidence: fn(LocalCapturedAnalysis, ResolvedEngine) -> Result<CapturedScanEvidence>,
    ) -> Self {
        Self { analysis, evidence }
    }

    pub fn analysis(self) -> crate::LocalCaptureAnalysisKind {
        self.analysis
    }

    /// Select and authenticate a saved original with the same route used by the later scan.
    pub(crate) fn authenticate(
        self,
        captured: crate::LocalCaptureById,
        roster: &culprit_model::Roster,
        route: &crate::connection::SavedRoute,
    ) -> Result<CapturedScanEvidence> {
        let owner = roster.require(&route.stored.engine)?;
        let analysis = captured.into_scan_analysis(roster, route, self.analysis)?;
        (self.evidence)(analysis, owner)
    }
}

type AppendOriginal = Box<dyn FnOnce(&mut Snapshot) -> Result<()> + Send + Sync>;

pub(crate) struct CapturedScanEvidence(AppendOriginal);

impl CapturedScanEvidence {
    pub(super) fn batch(originals: Vec<Self>) -> Self {
        Self(Box::new(move |snapshot| originals.into_iter().try_for_each(|original| original.attach(snapshot))))
    }

    pub(crate) fn attach(self, snapshot: &mut Snapshot) -> Result<()> {
        self.0(snapshot)
    }

    fn authenticated<R: Send + Sync + 'static>(
        owner: ResolvedEngine,
        original: Box<R>,
        append: fn(&mut Snapshot, Box<R>) -> Result<()>,
    ) -> Self {
        Self(Box::new(move |snapshot| {
            EngineAccess::admitted(owner).require_owner(&snapshot.server.engine)?;
            append(snapshot, original)
        }))
    }
}

/// A declaration keeps validation and retention on the same concrete read type. Only the resulting
/// one-shot operation crosses the shared scan boundary, without a downcast or a second dispatch.
pub(crate) struct RegisteredRead<R> {
    engine: EngineId,
    validate: fn(&R, EngineAccess) -> Result<()>,
    append: fn(&mut Snapshot, Box<R>) -> Result<()>,
}

impl<R: Send + Sync + 'static> RegisteredRead<R> {
    pub(crate) fn admit(&self, owner: ResolvedEngine, read: Box<R>) -> Result<CapturedScanEvidence> {
        let access = EngineAccess::admitted(owner);
        access.require_owner(&self.engine)?;
        (self.validate)(&read, access)?;
        Ok(CapturedScanEvidence::authenticated(owner, read, self.append))
    }
}

type Operational = RegisteredRead<CapturedOperationalRead>;

impl Operational {
    fn local(&self, captured: LocalCapturedAnalysis, owner: ResolvedEngine) -> Result<CapturedScanEvidence> {
        let LocalCapturedAnalysis::Snapshot(snapshot) = captured else {
            return Err(DeliveryProblem::InvalidContract.error());
        };
        self.admit(owner, snapshot.into_read())
    }

    pub(super) fn completed(&self, captured: CompletedSnapshot, owner: ResolvedEngine) -> Result<CapturedScanEvidence> {
        self.admit(owner, Box::new(captured.into_operational_read()?))
    }
}

#[cfg(test)]
mod change_capture_tests;
#[cfg(test)]
mod numa_node_tests;
#[cfg(test)]
mod query_wait_tests;
