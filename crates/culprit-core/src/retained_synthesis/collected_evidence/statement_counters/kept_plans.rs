//! Show each statement with the plan that its server used last for it. What a plan counted stays out of the report, because
//! nobody knows how much of it belongs to the hour.
use super::super::{Result, RetainedAccess, invalid};
use crate::{
    engines::SavedCounters,
    evidence::{NativeProjection, NativeRange},
};
use culprit_check_kit::statement_report::{KeptPlans, LastPlans};
use culprit_evidence::original_projection::{finding::StatementEvidence, window::history::read_plan};
use culprit_model::{
    LocalizedText,
    derived_diagnosis::CollectedAnalysisLimitation,
    locate_error,
    workload::{PlanHistory, PlanHistoryKind},
};

pub(super) struct Attached<'read, 'a> {
    pub kept: KeptPlans,
    pub counters: &'read SavedCounters<'a>,
    pub originals: &'read [&'a NativeProjection<'a>],
    pub engine: RetainedAccess<'read>,
}

impl Attached<'_, '_> {
    /// Without a read of the plans the report stays as it is, and says that the checks had none.
    pub fn attach(
        self,
        workload: &mut crate::Workload,
        evidence: &mut StatementEvidence,
        limitations: &mut Vec<CollectedAnalysisLimitation>,
    ) -> Result<()> {
        let Self { kept, counters, originals, engine } = self;
        let Some(selected) = counters.kept_plans::<NativeRange>(kept.source, originals)? else { return Ok(()) };
        let context = counters.read().context().ok_or_else(|| locate_error!(invalid()))?;
        let (label, note) = ((kept.label)(context), (kept.note)(selected.is_complete()));
        let parse = RetainedAccess::plan_parser(engine.roster());
        let last = LastPlans::of(selected.plans());
        for query in &mut workload.queries {
            let Some((position, plan)) = query.native_identity.as_ref().and_then(|query| last.used_by(query)) else {
                continue;
            };
            let definition = &plan.definition;
            query.plan = read_plan(definition, |text| parse(engine.owner(), text), limitations)?;
            query.plan_id = Some(definition.id.clone());
            query.native_plan_identity = Some(definition.identity.clone());
            query.plan_history = Some(PlanHistory {
                source: LocalizedText::new(label.clone()),
                kind: PlanHistoryKind::Cache,
                note: LocalizedText::new(note.clone()),
                captured_plan_id: Some(definition.id.clone()),
                captured_plan: None,
            });
            evidence.add_plan(&query.id, selected.reference(position)?)?;
        }
        Ok(())
    }
}
