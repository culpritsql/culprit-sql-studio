use std::sync::Arc;

use super::checks::context::CheckContext;
use culprit_check_kit::Contributions;

use super::{checks::BuiltinCheck, portable::ScanInputs};
use crate::SnapshotDraft as Snapshot;
use crate::{Check, CheckEngines, Finding, ResolvedSnapshot};
use culprit_model::error::Result;
use culprit_model::{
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
            Registration::Builtin(check) => check.info_in(engines),
            Registration::Extension(check) => check.info_in(engines),
        }
    }

    pub(super) fn evidence_in(&self, snapshot: &Snapshot, access: EngineAccess) -> CheckEvidence {
        match &self.0 {
            Registration::Builtin(check) => check.evidence_in(snapshot, access),
            Registration::Extension(check) => check.evidence_in(snapshot, access),
        }
    }

    /// Run one registered check without report refinement. The pipeline shares the admitted scan across Kit slots.
    pub fn run_in(&self, snapshot: &Snapshot, access: EngineAccess, plans: CheckPlans<'_>) -> Result<Vec<Finding>> {
        match &self.0 {
            Registration::Builtin(check) => {
                let source = ResolvedSnapshot::open(snapshot, plans.roster(), access.resolved())?;
                let inputs = ScanInputs::new(source)?;
                let contributions = inputs.contributions(&Contributions::default())?;
                check.diagnose(&CheckContext::new(source, &inputs.scan(&contributions)?)?)
            }
            Registration::Extension(check) => Ok(check.run_in(snapshot, access, plans)),
        }
    }

    pub(super) fn run_prepared(&self, context: &CheckContext<'_>) -> Result<Vec<Finding>> {
        let source = context.source;
        match &self.0 {
            Registration::Builtin(check) => check.diagnose(context),
            Registration::Extension(check) => Ok(check.run_in(
                source.wire(),
                EngineAccess::admitted(source.engine()),
                CheckEngines::Admitted(source.roster()).plans(),
            )),
        }
    }
}

#[cfg(test)]
mod tests;
