//! Register the portable runtime-variation finding with qualified native compilation context.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_checks::runtime_variation::ParameterSensitiveDiagnosis;

use culprit_model::{Result, SnapshotBase};

check!(ParameterSensitiveCheck: culprit_checks::runtime_variation::DECLARATION, kit = run);

pub(crate) fn bind<'a>(source: crate::ResolvedSnapshot<'a>, base: &'a SnapshotBase) -> ParameterSensitiveDiagnosis<'a> {
    let snapshot = source.wire();
    let roster = source.roster();
    ParameterSensitiveDiagnosis::bind(base, source.policies(), move |position| {
        let query = snapshot.queries().get(position).ok_or(culprit_model::EngineRefusal::InvalidSource)?;
        let Some(plan) = &query.plan else { return Ok(None) };
        roster.admit_value(plan).map_err(culprit_model::EngineRefusal::from)?;
        roster.require(&plan.engine)?;
        Ok(plan.facts().compiled_parameters.clone())
    })
}

fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}

#[cfg(test)]
mod tests;
