//! Authenticated originals bring their owner's one-shot append operation to the settled scan.
//! Both journal lookup paths validate before provider acquisition. The private snapshot is discarded
//! on any attachment failure, so an incomplete set cannot reach analysis or persistence.

mod source_acquisition;

use crate::{LocalCapturedAnalysis, local_captures::SettingsRead};
use culprit_core::{
    EngineReportKind, LocalSnapshotReport, SnapshotDraft as Snapshot,
    retained_synthesis::operational_reports::{explain_history, keep_original, keep_original_settings},
    telemetry::{CapturedHistoryRead, CapturedOperationalRead, EngineInterval},
};
use culprit_model::{Engine, EngineId, engine_access::EngineAccess, error::Result, error_detail::DeliveryProblem};
use culprit_native_collector::collector::outbox::CompletedSnapshot;

/// The original capture a scan may attach. A report-only analysis cannot enter this route.
#[derive(Clone, Copy, Debug)]
pub struct ScanAttachment {
    analysis: crate::LocalCaptureAnalysisKind,
    evidence: fn(LocalCapturedAnalysis, Engine) -> Result<CapturedScanEvidence>,
}

/// An option of the scan command that names a saved capture, and the catalog key of its help.
pub struct AttachmentOption {
    pub name: &'static str,
    pub help: &'static str,
    pub attachment: ScanAttachment,
}

impl ScanAttachment {
    /// One option for every saved capture that a scan can carry.
    pub fn options() -> impl Iterator<Item = AttachmentOption> {
        std::iter::once(source_acquisition::option()).chain(
            EngineReportKind::attachment_options()
                .map(|(kind, option)| Self::own(kind).option(option.name, option.help)),
        )
    }

    fn option(self, name: &'static str, help: &'static str) -> AttachmentOption {
        AttachmentOption { name, help, attachment: self }
    }

    const fn new(
        analysis: crate::LocalCaptureAnalysisKind,
        evidence: fn(LocalCapturedAnalysis, Engine) -> Result<CapturedScanEvidence>,
    ) -> Self {
        Self { analysis, evidence }
    }

    /// The capture of a report that only its own engine has.
    pub const fn own(kind: EngineReportKind) -> Self {
        Self::new(crate::LocalCaptureAnalysisKind::Engine(kind), own_original)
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
        owner: Engine,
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
struct RegisteredRead<R, V> {
    engine: EngineId,
    validate: V,
    append: fn(&mut Snapshot, Box<R>) -> Result<()>,
}

impl<R: Send + Sync + 'static, V: FnOnce(&R, EngineAccess) -> Result<()>> RegisteredRead<R, V> {
    fn admit(self, owner: Engine, read: Box<R>) -> Result<CapturedScanEvidence> {
        let access = EngineAccess::admitted(owner);
        access.require_owner(&self.engine)?;
        (self.validate)(&read, access)?;
        Ok(CapturedScanEvidence::authenticated(owner, read, self.append))
    }
}

fn own_original(captured: LocalCapturedAnalysis, owner: Engine) -> Result<CapturedScanEvidence> {
    let invalid = || DeliveryProblem::InvalidContract.error();
    let snapshot = match captured {
        LocalCapturedAnalysis::Snapshot(snapshot) => snapshot,
        LocalCapturedAnalysis::Settings(settings) => {
            let declaration = settings.report().snapshot_declaration().ok_or_else(invalid)?;
            return admit_settings(declaration.kind, settings.into_read(), owner);
        }
        LocalCapturedAnalysis::History(history) => {
            let declaration = history.report().history_declaration().ok_or_else(invalid)?;
            return admit_history(declaration.kind, history.into_read(), owner);
        }
        _ => return Err(invalid()),
    };
    let LocalSnapshotReport::Engine(report) = snapshot.report() else {
        return Err(invalid());
    };
    let declaration = report.snapshot_declaration().ok_or_else(invalid)?;
    admit_own(declaration.kind, snapshot.into_read(), owner)
}

/// The report's engine says how a scan keeps the capture, or that no scan does.
fn admit_own(
    kind: EngineReportKind,
    read: Box<CapturedOperationalRead>,
    owner: Engine,
) -> Result<CapturedScanEvidence> {
    let keep = keep_original(kind, &read, EngineAccess::admitted(owner))?;
    RegisteredRead {
        engine: read.description.target.engine(),
        validate: |_: &CapturedOperationalRead, _| Ok(()),
        append: keep,
    }
    .admit(owner, read)
}

/// The report's engine says how a scan keeps a settings capture, or that no scan does.
pub(crate) fn admit_settings(
    kind: EngineReportKind,
    read: Box<SettingsRead>,
    owner: Engine,
) -> Result<CapturedScanEvidence> {
    let keep = keep_original_settings(kind, &read, EngineAccess::admitted(owner))?;
    RegisteredRead { engine: read.description.target.engine(), validate: |_: &SettingsRead, _| Ok(()), append: keep }
        .admit(owner, read)
}

/// A scan holds a whole history only if its report can be made. The history's engine says where it keeps it.
pub(crate) fn admit_history(
    kind: EngineReportKind,
    read: Box<CapturedHistoryRead>,
    owner: Engine,
) -> Result<CapturedScanEvidence> {
    RegisteredRead {
        engine: read.description.target.engine(),
        validate: move |read: &CapturedHistoryRead, access| explain_history(kind, read, access).map(drop),
        append: EngineInterval::keep,
    }
    .admit(owner, read)
}

pub(super) fn completed_own_snapshot(
    kind: EngineReportKind,
    is_settings: bool,
    captured: CompletedSnapshot,
    owner: Engine,
) -> Result<CapturedScanEvidence> {
    if is_settings {
        admit_settings(kind, Box::new(captured.into_pool_settings_read()?), owner)
    } else {
        admit_own(kind, Box::new(captured.into_operational_read()?.into_read()), owner)
    }
}

#[cfg(test)]
mod change_capture_tests;
#[cfg(test)]
mod numa_node_tests;
