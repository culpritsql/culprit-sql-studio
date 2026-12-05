//! Bind retained interpretation to the authenticated original and the operation's roster.
use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
use crate::retained_synthesis::retained_plan::RetainedPlans;
use crate::{Plan, Report, SnapshotDraft as Snapshot, synthesis_report::RetainedReportParts};
use culprit_check_kit::Contributions;
use culprit_model::{
    EngineId, EngineRefusal, PlanPolicy, ResolvedEngine, Result, Roster, error_detail::DeliveryProblem,
};
use culprit_plans::PlanReadStep;

#[derive(Clone, Copy)]
pub(crate) enum RetainedAccess<'a> {
    Admitted { roster: &'a Roster, owner: ResolvedEngine },
}

impl<'a> RetainedAccess<'a> {
    pub(crate) fn resolve(roster: Option<&'a Roster>, id: EngineId) -> Result<Self> {
        let roster = roster.ok_or(EngineRefusal::InvalidSource)?;
        Ok(Self::Admitted { roster, owner: roster.require(&id)? })
    }

    pub(crate) fn bind(roster: &'a Roster, owner: ResolvedEngine, id: EngineId) -> Result<Self> {
        if owner.id() != id {
            return Err(DeliveryProblem::Integrity.error());
        }
        Self::resolve(Some(roster), id)
    }

    pub(crate) fn id(self) -> EngineId {
        let Self::Admitted { owner, .. } = self;
        owner.id()
    }

    pub(crate) fn owner(self) -> Option<ResolvedEngine> {
        let Self::Admitted { owner, .. } = self;
        Some(owner)
    }

    pub(crate) fn admitted_owner(self) -> Result<ResolvedEngine> {
        self.owner().ok_or_else(|| EngineRefusal::InvalidSource.into())
    }

    pub(crate) fn roster(self) -> Option<&'a Roster> {
        let Self::Admitted { roster, .. } = self;
        Some(roster)
    }

    #[cfg(any(test, feature = "native-plan-codecs"))]
    pub(crate) fn require_parser(self, tag: &str) -> Result<()> {
        let Self::Admitted { roster, owner } = self;
        RetainedPlans::new(owner, culprit_core::analysis::plan_presentation::scope(roster)).require_codec(tag)
    }

    pub(crate) fn detect(self, text: &str) -> Result<Option<culprit_plans::DetectedFormat>> {
        let Self::Admitted { roster, owner } = self;
        RetainedPlans::new(owner, culprit_core::analysis::plan_presentation::scope(roster)).detect(text)
    }

    pub(crate) fn parse(self, text: &str) -> Result<Option<Plan>> {
        self.parse_observing(text, |_, _| {})
    }

    fn parse_observing(
        self,
        text: &str,
        observe: impl FnMut(PlanReadStep, &'static PlanPolicy),
    ) -> Result<Option<Plan>> {
        let Self::Admitted { roster, owner } = self;
        RetainedPlans::new(owner, culprit_core::analysis::plan_presentation::scope(roster)).parse(text, observe)
    }

    pub(crate) fn run(self, builder: &dyn ReportPartsBuilder, snapshot: Snapshot) -> Result<Report> {
        self.run_with_contributions(builder, snapshot, &Contributions::default())
    }

    pub(crate) fn run_with_contributions(
        self,
        builder: &dyn ReportPartsBuilder,
        snapshot: Snapshot,
        contributions: &Contributions,
    ) -> Result<Report> {
        let Self::Admitted { roster, owner } = self;
        culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot, roster, owner, contributions },
            |input| builder.build(input),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_report_builder_cannot_substitute_a_different_observation() {
        struct ReplaceId(culprit_core::analysis::Pipeline);
        impl ReportPartsBuilder for ReplaceId {
            fn required_capabilities(&self, roster: &Roster) -> std::collections::BTreeSet<culprit_model::Capability> {
                self.0.required_capabilities(roster)
            }
            fn build(&self, input: ReportInput<'_>) -> Result<Report> {
                let mut report = self.0.build(input)?;
                report.snapshot.id = "different-observation".into();
                Ok(report)
            }
        }
        let roster = culprit_portable_roster::builtin_roster();
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
        let access = RetainedAccess::resolve(Some(&roster), snapshot.server.engine.clone()).unwrap();
        let error = access.run(&ReplaceId(culprit_core::analysis::Pipeline::builtin()), snapshot).unwrap_err();
        assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }

    #[test]
    fn retained_reads_use_the_admitted_owner_format() {
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        let reader = RetainedAccess::resolve(Some(&roster), crate::engine_ids::POSTGRES).unwrap();
        let postgres = r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#;
        let mysql = r#"{"query_block":{"select_id":1,"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":10}}}"#;
        let mut steps = Vec::new();
        let plan = reader.parse_observing(postgres, |step, owner| steps.push((step, owner.id()))).unwrap().unwrap();
        assert_eq!(plan.engine, crate::engine_ids::POSTGRES);
        assert!(!steps.is_empty());
        assert!(steps.iter().all(|(_, id)| *id == crate::engine_ids::POSTGRES));
        assert!(
            reader.parse_observing(mysql, |step, _| panic!("a foreign format reached {step:?}")).unwrap().is_none()
        );
    }
}
