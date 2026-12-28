//! The engines that can say what holds cleanup back, each behind the types of its own facts.
//!
//! The generated list names them. Any other engine has nothing to add to the oldest transaction, and no such report.

#[cfg(engine_answers = "cleanup")]
use crate::facts::EngineFact;
use crate::{Observation, SnapshotDraft, telemetry::CollectionDescription};
use culprit_check_kit::maintenance::{RetainedCleanup, RetentionSlotProof};
#[cfg(engine_answers = "cleanup")]
use culprit_check_kit::own_cleanup::ReadsCleanup;
#[cfg(engine_answers = "cleanup")]
use culprit_checks::views::cleanup::explain_scan;
use culprit_checks::views::cleanup::finish_scan;
use culprit_model::{EngineId, Result, cleanup_report::CleanupReport, resources::OpenTransaction};
use std::{collections::BTreeSet, sync::LazyLock};

/// A report, or why there is none, and the sources that it refused.
type Explained = (Result<CleanupReport>, BTreeSet<String>);

pub(crate) struct CleanupEngine {
    engine: EngineId,
    /// Who holds cleanup back, for the check that names them.
    pub(crate) holders: fn(&SnapshotDraft) -> Vec<RetainedCleanup>,
    /// The replication slots that alone hold it back, for the rule that joins their findings.
    pub(crate) lone_slots: fn(&SnapshotDraft) -> Vec<RetentionSlotProof>,
    explain: fn(&SnapshotDraft) -> Option<Explained>,
    /// Refuse a saved capture that can't answer alone.
    pub(crate) check_saved: fn(&CollectionDescription, &[&Observation]) -> Result<()>,
    /// Whether the report is about this source of a saved capture.
    pub(crate) reports: fn(&str) -> bool,
    /// Whether this operational row supports the retained oldest-transaction holder.
    pub(crate) supports_holder: fn(&Observation, &OpenTransaction) -> bool,
}

impl CleanupEngine {
    pub(crate) fn of(engine: &EngineId) -> Option<&'static Self> {
        static ENGINES: LazyLock<Vec<CleanupEngine>> =
            LazyLock::new(|| culprit_knowledge_roster::each_engine!(cleanup, [EngineFact], cleanup_of).into());
        ENGINES.iter().find(|one| one.engine == *engine)
    }
}

#[cfg(engine_answers = "cleanup")]
fn cleanup_of<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> CleanupEngine
where
    Own: ReadsCleanup<SnapshotDraft> + 'static,
{
    CleanupEngine {
        engine,
        holders: Own::holders,
        lone_slots: Own::lone_slots,
        explain: |snapshot| Own::scanned(snapshot, &snapshot.server.database, &snapshot.sources).map(explain_scan),
        check_saved: |source, rows| Own::check_saved(source, rows.iter().copied()),
        reports: Own::reports,
        supports_holder: Own::supports_holder,
    }
}

/// The report on what a scan read about cleanup. What was left out of it is noted in the scan.
pub(crate) fn explain(snapshot: &mut SnapshotDraft) -> Option<CleanupReport> {
    let (explained, refused) = (CleanupEngine::of(&snapshot.server.engine)?.explain)(snapshot)?;
    finish_scan(explained, &mut snapshot.notes, refused)
}
