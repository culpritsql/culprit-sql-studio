//! Compose every available portable diagnosis using the same ordered check slots.

use crate::ResolvedSnapshot;
use culprit_check_kit::{Check, Contributed, Contributions, Scan};
use culprit_model::engine_access::EngineAccess;
use culprit_model::{EngineRefusal, Result, SectionProvenance, SnapshotBase, finding::Finding};

use crate::analysis::checks::{self, context::CheckContext};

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
        let scan = Scan::open(self.base(), self.source.engine(), contributions)?;
        Ok(scan
            .with_analysis_policies(self.source.policies())
            .with_file_stamps(self.source.wire().redaction_stamps.as_ref()))
    }

    pub(crate) fn contributions(&self, mut supplied: Contributions) -> Result<Contributions> {
        // Check the supplied input before any owner projection can replace it.
        self.scan(&supplied)?;
        let owner = self.source.engine();
        let origin = scan_origin(self.source, self.base());
        let Some(projected) = crate::native_spec(owner).check_contributions(self.source, origin)? else {
            if supplied.config_cases.is_some() || supplied.automatic_plan_correction.is_some() {
                return Err(EngineRefusal::InvalidSource.into());
            }
            return Ok(supplied);
        };
        Contributed::reconcile(&mut supplied.config_cases, projected.config_cases)?;
        Contributed::reconcile(&mut supplied.automatic_plan_correction, projected.automatic_plan_correction)?;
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
) -> Result<Vec<Finding>> {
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
    let engines = crate::CheckEngines::Admitted(source.roster());
    let mut ids = std::collections::BTreeSet::new();
    let mut findings = Vec::new();
    for check in checks::builtins() {
        let info = check.info_in(engines);
        if ids.insert(info.id) && info.engines.contains(&source.engine().id()) {
            // The portable contract does not carry native-only finding attachments.
            findings.extend(
                check.diagnose(&context)?.into_iter().map(|finding| finding.base.map_facts(|facts| facts.base)),
            );
        }
    }
    for check in extra {
        if ids.insert(check.declaration().id.clone()) {
            findings.extend(context.extension(*check)?);
        }
    }
    Ok(findings)
}
