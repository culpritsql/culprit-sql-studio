use std::sync::Arc;

use super::checks::context::CheckContext;
use culprit_check_kit::{Contributions, PlansOfDay, captured::Captured, engine_policy::AnalysisPolicies};

use super::{checks::BuiltinCheck, portable::ScanInputs};
use crate::SnapshotDraft as Snapshot;
use crate::{Check, Finding, ResolvedSnapshot};
use culprit_model::error::Result;
use culprit_model::{
    CheckEngines, CheckId, EngineRefusal, SharedResourceIdentity,
    check_evidence::CheckEvidence,
    engine_access::{CheckPlans, EngineAccess},
    finding::CheckInfo,
};
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;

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

    /// Who or what can be responsible for the problem that it finds.
    pub(crate) fn responsible(&self) -> Responsibility {
        match &self.0 {
            Registration::Builtin(check) => check.declaration().responsible,
            Registration::Extension { check, .. } => check.responsible(),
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
    pub(super) fn admitted_info_in(&self, engines: CheckEngines<'_>, policies: &AnalysisPolicies) -> Result<CheckInfo> {
        let info = self.info_with(engines, policies);
        if matches!(&self.0, Registration::Extension { id, .. } if id != &info.id) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(info)
    }

    /// The check as the shipped engines run it.
    pub fn info_in(&self, engines: CheckEngines<'_>) -> CheckInfo {
        self.info_with(engines, crate::engines::builtin_analysis_policies())
    }

    fn info_with(&self, engines: CheckEngines<'_>, policies: &AnalysisPolicies) -> CheckInfo {
        match &self.0 {
            Registration::Builtin(check) => check.declaration().info(engines.roster().engines(), policies),
            Registration::Extension { check, .. } => engines.restrict(check.info_in(engines)),
        }
    }

    /// Whether the check may judge this server, or a database if there is none. A check from outside can't say that it
    /// judges a whole server.
    pub fn judges(&self, whole_server: Option<&SharedResourceIdentity>) -> bool {
        match &self.0 {
            Registration::Builtin(check) => check.declaration().judges.covers(whole_server),
            Registration::Extension { .. } => whole_server.is_none(),
        }
    }

    /// Whether a capture that brings this has the check's own evidence. One from outside doesn't declare any.
    pub fn reads(&self, captured: &Captured) -> bool {
        match &self.0 {
            Registration::Builtin(check) => captured.is_for(check.declaration().requires),
            Registration::Extension { .. } => true,
        }
    }

    /// Whether the check is about this scan. One from outside doesn't declare its evidence, so it runs with every
    /// capture of a database.
    pub(super) fn is_for(&self, scan: &culprit_check_kit::Scan<'_>) -> bool {
        match &self.0 {
            Registration::Builtin(check) => scan.is_for(check.declaration()),
            Registration::Extension { .. } => self.judges(scan.whole_server()),
        }
    }

    pub(super) fn evidence_in(
        &self,
        snapshot: &Snapshot,
        access: EngineAccess,
        plans_of_day: Option<&PlansOfDay>,
    ) -> CheckEvidence {
        match &self.0 {
            Registration::Builtin(check) => check.evidence_in(snapshot, access, plans_of_day),
            Registration::Extension { check, .. } => check.evidence_in(snapshot, access),
        }
    }

    /// Run one registered check without report refinement. The pipeline shares the admitted scan across Kit slots.
    pub fn run_in(&self, snapshot: &Snapshot, access: EngineAccess, plans: CheckPlans<'_>) -> Result<Vec<Finding>> {
        self.run(ResolvedSnapshot::open(snapshot, plans.roster(), access.resolved())?)
    }

    pub fn run(&self, source: ResolvedSnapshot<'_>) -> Result<Vec<Finding>> {
        match &self.0 {
            Registration::Builtin(check) => {
                let inputs = ScanInputs::new(source)?;
                let contributions = inputs.contributions(Contributions::default())?;
                check.diagnose(&CheckContext::new(source, &inputs.scan(&contributions)?)?)
            }
            Registration::Extension { id, check } => {
                self.admitted_info_in(CheckEngines::Admitted(source.roster()), source.policies())?;
                let findings = run_extension(check.as_ref(), id, source)?;
                source.roster().admit_value(&findings)?;
                Ok(findings)
            }
        }
    }

    pub(super) fn run_prepared(&self, context: &CheckContext<'_>) -> Result<Vec<Finding>> {
        match &self.0 {
            Registration::Builtin(check) => check.diagnose(context),
            Registration::Extension { id, check } => run_extension(check.as_ref(), id, context.source),
        }
    }
}

fn run_extension(check: &dyn Check, id: &CheckId, source: ResolvedSnapshot<'_>) -> Result<Vec<Finding>> {
    let findings = check.run_in(source.wire(), source.access(), CheckPlans::new(source.roster()));
    culprit_checks::pipeline::verify_finding_owners(id, findings.iter().map(|finding| &finding.base))?;
    Ok(findings)
}

#[cfg(test)]
mod tests;
