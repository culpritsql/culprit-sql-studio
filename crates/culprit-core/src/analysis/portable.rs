//! Compose every available portable diagnosis using the same ordered check slots.

use crate::ResolvedSnapshot;
use culprit_check_kit::{Check, Contributions, Scan};
use culprit_model::engine_access::EngineAccess;
use culprit_model::{EngineRefusal, Result, SectionProvenance, SnapshotBase};

use crate::analysis::checks::{self, context::CheckContext};
use crate::engines::place::engine_of;

/// Keep only the portable base alongside a prepared snapshot. Moving the original
/// companions back into the draft avoids copying native observation histories.
/// The callback cannot retain a plan, a scan or a catalog after refinement.
pub(super) fn with_prepared_scan<R>(
    snapshot: crate::SnapshotDraft,
    context: super::pipeline::PrepareContext<'_>,
    run: impl FnOnce(&ScanInputs<'_>) -> Result<R>,
) -> Result<(crate::SnapshotDraft, R)> {
    let checked = crate::Snapshot::try_from(snapshot)?;
    let base = checked.base().clone();
    let snapshot = checked.into_draft()?;
    let result = run(&ScanInputs { source: context.resolve(&snapshot)?, base })?;
    Ok((snapshot, result))
}

/// One admitted draft supplies both the portable scan and the owner-specific projections.
pub(crate) struct ScanInputs<'s> {
    pub(super) source: ResolvedSnapshot<'s>,
    base: SnapshotBase,
}

impl<'s> ScanInputs<'s> {
    pub(crate) fn new(source: ResolvedSnapshot<'s>) -> Result<Self> {
        Ok(Self { source, base: source.wire().checked_base()? })
    }

    pub(crate) fn base(&self) -> &SnapshotBase {
        &self.base
    }

    pub(crate) fn scan<'a>(&'a self, contributions: &'a Contributions) -> Result<Scan<'a>> {
        Scan::open(self.base(), self.source.engine(), contributions, self.source.policies())
    }

    pub(crate) fn contributions(&self, mut supplied: Contributions) -> Result<Contributions> {
        self.scan(&supplied)?;
        // Only the engine's facts of this scan say it, so nobody else may.
        if supplied.pinning_note.is_some() {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let engine = engine_of(&self.source.engine().id());
        supplied.pinning_note = engine.and_then(|engine| engine.pinning_note(self.source.wire()));
        Ok(supplied)
    }
}

pub(crate) fn scan_origin(source: ResolvedSnapshot<'_>, base: &SnapshotBase) -> SectionProvenance {
    let fields = base.fields();
    SectionProvenance {
        engine: source.engine().id(),
        scan_id: Some(fields.id.clone()),
        database: fields.identity.clone(),
        taken_at: fields.taken_at.clone(),
    }
}

/// Open an admitted Core snapshot and attach its owner-qualified contributions.
pub fn analyze_portable_snapshot(
    source: ResolvedSnapshot<'_>,
    contributions: Contributions,
    extra: &[&dyn Check],
) -> Result<culprit_check_kit::Findings> {
    let inputs = ScanInputs::new(source)?;
    let mut contributions = inputs.contributions(contributions)?;
    let jobs = crate::analysis::jobs::explain_snapshot(
        source.wire(),
        EngineAccess::admitted(source.engine()),
        source.roster(),
    )?;
    crate::analysis::jobs::bind_contribution(source, jobs.as_ref(), &mut contributions)?;
    let scan = inputs.scan(&contributions)?;

    let context = CheckContext::new(source, &scan)?;
    let mut ids = std::collections::BTreeSet::new();
    let mut findings = Vec::new();
    for check in checks::builtins() {
        let declaration = check.declaration();
        if ids.insert(&declaration.id) && scan.runs(declaration) {
            // The portable contract does not carry native-only finding attachments.
            findings.extend(
                check.diagnose(&context)?.into_iter().map(|finding| finding.base.map_facts(|facts| facts.base)),
            );
        }
    }
    let mut findings = context.with_the_rest(findings);
    findings.extend(context.extensions(extra, ids)?);
    Ok(findings)
}
