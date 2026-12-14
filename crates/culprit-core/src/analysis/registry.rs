use std::sync::Arc;

use super::checks::context::CheckContext;
use culprit_check_kit::Contributions;

use super::{checks::BuiltinCheck, portable::ScanInputs};
use crate::SnapshotDraft as Snapshot;
use crate::{Check, CheckEngines, Finding, ResolvedSnapshot};
use culprit_model::error::Result;
use culprit_model::{
    CheckId, EngineRefusal,
    check_evidence::CheckEvidence,
    engine_access::{CheckPlans, EngineAccess},
    finding::CheckInfo,
};

/// One ordered registration for a Kit diagnosis or an embedding application’s extension.
#[derive(Clone)]
pub struct RegisteredCheck(Registration);

#[derive(Clone)]
enum Registration {
    Builtin(BuiltinCheck),
    Extension { id: CheckId, check: Arc<dyn Check> },
}

impl RegisteredCheck {
    pub(super) fn builtin(check: BuiltinCheck) -> Self {
        Self(Registration::Builtin(check))
    }

    pub(super) fn extension(id: CheckId, check: Arc<dyn Check>) -> Self {
        Self(Registration::Extension { id, check })
    }

    pub(super) fn id(&self) -> &CheckId {
        match &self.0 {
            Registration::Builtin(check) => &check.declaration().id,
            Registration::Extension { id, .. } => id,
        }
    }

    pub(crate) fn extend_capabilities(
        &self,
        engines: CheckEngines<'_>,
        capabilities: &mut std::collections::BTreeSet<culprit_model::Capability>,
    ) {
        match &self.0 {
            Registration::Builtin(check) => capabilities.extend(check.declaration().capabilities),
            Registration::Extension { .. } => capabilities.extend(self.info_in(engines).requires),
        }
    }

    /// The current language and roster can change between runs. The registered identity cannot.
    pub(super) fn admitted_info_in(&self, engines: CheckEngines<'_>) -> Result<CheckInfo> {
        let info = self.info_in(engines);
        if matches!(&self.0, Registration::Extension { id, .. } if id != &info.id) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(info)
    }

    pub fn info_in(&self, engines: CheckEngines<'_>) -> CheckInfo {
        match &self.0 {
            Registration::Builtin(check) => check.info_in(engines),
            Registration::Extension { check, .. } => engines.restrict(check.info_in(engines)),
        }
    }

    pub(super) fn evidence_in(&self, snapshot: &Snapshot, access: EngineAccess) -> CheckEvidence {
        match &self.0 {
            Registration::Builtin(check) => check.evidence_in(snapshot, access),
            Registration::Extension { check, .. } => check.evidence_in(snapshot, access),
        }
    }

    /// Run one registered check without report refinement. The pipeline shares the admitted scan across Kit slots.
    pub fn run_in(&self, snapshot: &Snapshot, access: EngineAccess, plans: CheckPlans<'_>) -> Result<Vec<Finding>> {
        let source = ResolvedSnapshot::open(snapshot, plans.roster(), access.resolved())?;
        match &self.0 {
            Registration::Builtin(check) => {
                let inputs = ScanInputs::new(source)?;
                let contributions = inputs.contributions(Contributions::default())?;
                check.diagnose(&CheckContext::new(source, &inputs.scan(&contributions)?)?)
            }
            Registration::Extension { check, .. } => {
                self.admitted_info_in(CheckEngines::Admitted(plans.roster()))?;
                let findings = check.run_in(snapshot, access, plans);
                plans.roster().admit_value(&findings)?;
                Ok(findings)
            }
        }
    }

    pub(super) fn run_prepared(&self, context: &CheckContext<'_>) -> Result<Vec<Finding>> {
        let source = context.source;
        match &self.0 {
            Registration::Builtin(check) => check.diagnose(context),
            Registration::Extension { check, .. } => Ok(check.run_in(
                source.wire(),
                EngineAccess::admitted(source.engine()),
                CheckEngines::Admitted(source.roster()).plans(),
            )),
        }
    }
}

#[cfg(test)]
mod tests;
