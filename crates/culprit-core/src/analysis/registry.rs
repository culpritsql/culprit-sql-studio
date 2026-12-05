use std::sync::Arc;

use culprit_check_kit::{Contributions, Scan};

use super::{checks::BuiltinCheck, portable::ScanInputs};
use crate::{Check, CheckEngines, CheckEvidence, CheckInfo, CheckPlans, EngineAccess, Finding, ResolvedSnapshot};
use crate::{Result, SnapshotDraft as Snapshot};

/// One ordered check registration. The pipeline retains the existing plugin contract while built-ins move to Kit.
#[derive(Clone)]
pub struct RegisteredCheck(Registration);

#[derive(Clone)]
enum Registration {
    Builtin(BuiltinCheck),
    Extension(Arc<dyn Check>),
}

impl RegisteredCheck {
    pub(super) fn builtin(check: BuiltinCheck) -> Self {
        Self(Registration::Builtin(check))
    }

    pub(super) fn extension(check: Arc<dyn Check>) -> Self {
        Self(Registration::Extension(check))
    }

    pub fn info_in(&self, engines: CheckEngines<'_>) -> CheckInfo {
        match &self.0 {
            Registration::Builtin(BuiltinCheck::Legacy(check)) => check.info_in(engines),
            Registration::Builtin(BuiltinCheck::Kit(check)) => check.info_in(engines),
            Registration::Extension(check) => check.info_in(engines),
        }
    }

    pub(super) fn evidence_in(&self, snapshot: &Snapshot, access: EngineAccess) -> CheckEvidence {
        match &self.0 {
            Registration::Builtin(BuiltinCheck::Legacy(check)) => check.evidence_in(snapshot, access),
            Registration::Builtin(BuiltinCheck::Kit(check)) => check.evidence_in(snapshot, access),
            Registration::Extension(check) => check.evidence_in(snapshot, access),
        }
    }

    /// Run one registered check without report refinement. The pipeline shares the admitted scan across Kit slots.
    pub fn run_in(&self, snapshot: &Snapshot, access: EngineAccess, plans: CheckPlans<'_>) -> Result<Vec<Finding>> {
        match &self.0 {
            Registration::Builtin(BuiltinCheck::Kit(check)) => {
                let source = ResolvedSnapshot::open(snapshot, plans.roster(), access.resolved())?;
                let inputs = ScanInputs::new(source)?;
                let contributions = inputs.contributions(&Contributions::default())?;
                check.run(source, &inputs.scan(&contributions)?)
            }
            Registration::Builtin(BuiltinCheck::Legacy(check)) => Ok(check.run_in(snapshot, access, plans)),
            Registration::Extension(check) => Ok(check.run_in(snapshot, access, plans)),
        }
    }

    pub(super) fn run_prepared(&self, source: ResolvedSnapshot<'_>, scan: &Scan<'_>) -> Result<Vec<Finding>> {
        match &self.0 {
            Registration::Builtin(BuiltinCheck::Kit(check)) => check.run(source, scan),
            _ => self.run_in(
                source.wire(),
                EngineAccess::admitted(source.engine()),
                CheckEngines::Admitted(source.roster()).plans(),
            ),
        }
    }
}
