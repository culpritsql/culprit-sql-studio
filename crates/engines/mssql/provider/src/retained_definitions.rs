#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::plan_cache::reads::retained_definitions::*;

#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use crate::{actual::retained, cached_statements};
#[cfg(test)]
use culprit_model::Result;
#[cfg(test)]
use culprit_model::plan::DefinitionPayload;
#[cfg(test)]
use culprit_mssql_knowledge::{
    plan_cache::definitions::MssqlRetainedPlanDefinition,
    plan_capture::{DefinitionRead, PlanInputOrigin},
};
#[cfg(test)]
pub(crate) fn original(
    row: &Rec,
    layout: &Layout,
    origin: Option<PlanInputOrigin<'_>>,
    engine: culprit_model::ResolvedEngine,
) -> Result<DefinitionRead<MssqlRetainedPlanDefinition>> {
    let source_qualified = match &origin {
        Some(PlanInputOrigin::OriginalCapture { partition, .. }) => Some(partition.is_qualified()),
        Some(PlanInputOrigin::OriginalNative { read: Some(read) }) => Some(read.partition.is_qualified()),
        _ => None,
    };
    decode_original(row, layout, origin, engine).map_err(|failure| {
        diagnostics::report(failure.stage, row, source_qualified, &failure.error);
        failure.error
    })
}

#[cfg(test)]
use culprit_protocol::{CollectionBudget, CollectionStop};
#[cfg(test)]
pub(crate) fn select_sql(layout: &Layout) -> String {
    select_projection(layout, cached_statements::acquisition_frame::Projection::Statement, false)
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
pub(crate) mod diagnostics;
