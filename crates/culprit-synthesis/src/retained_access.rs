//! Bind retained interpretation to the authenticated original and the operation's roster.
use crate::report_parts::{ReportInput, ReportPartsBuilder};
use culprit_check_kit::Contributions;
use culprit_core::{Plan, Report, ResolvedReport, ResolvedSnapshot, SnapshotDraft as Snapshot};
use culprit_model::{
    EngineId, EngineRefusal, PlanPolicy, ResolvedEngine, Result, Roster, error_detail::DeliveryProblem,
};
use culprit_plans::{PlanReadError, PlanReadStep, PlanSource};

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

    pub(crate) fn require_parser(self, tag: &str) -> Result<()> {
        let Self::Admitted { roster, owner } = self;
        culprit_checks::plan_presentation::scope(roster)
            .require_codec(&owner.id(), tag)
            .map_err(|refusal| PlanReadError::from(refusal).into_error())
    }

    pub(crate) fn detect(self, text: &str) -> Result<Option<culprit_plans::DetectedFormat>> {
        let Self::Admitted { roster, owner } = self;
        match culprit_plans::detect_in(
            text,
            PlanSource::Retained(&owner.id()),
            false,
            culprit_checks::plan_presentation::scope(roster),
        ) {
            Ok(format) => Ok(format),
            Err(PlanReadError::Invalid(_)) => Ok(None),
            Err(refusal) => Err(refusal.into_error()),
        }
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
        match culprit_plans::read_plan_in(
            text,
            PlanSource::Retained(&owner.id()),
            false,
            culprit_checks::plan_presentation::scope(roster),
            observe,
        ) {
            Ok(plan) => Ok(Some(plan)),
            Err(PlanReadError::Invalid(_)) => Ok(None),
            Err(refusal) => Err(refusal.into_error()),
        }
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
        let owner = ResolvedSnapshot::open(&snapshot, roster, owner)?.engine();
        culprit_model::OwnerVisitor::walk(contributions, &mut |id| *id == owner.id())
            .map_err(|_| EngineRefusal::InvalidSource)?;
        let database = snapshot.database_identity();
        let id = snapshot.id.clone();
        let taken_at = snapshot.taken_at.clone();
        let report = builder.build(ReportInput { snapshot, roster, owner, contributions })?;
        if report.snapshot.id != id
            || report.snapshot.taken_at != taken_at
            || report.snapshot.database_identity() != database
        {
            return Err(DeliveryProblem::Integrity.error());
        }
        ResolvedReport::resolve(&report, roster)?;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_report_builder_cannot_substitute_a_different_observation() {
        struct ReplaceId(culprit_checks::Pipeline);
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
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/sqlite-demo.json")).unwrap();
        let access = RetainedAccess::resolve(Some(&roster), snapshot.server.engine.clone()).unwrap();
        let error = access.run(&ReplaceId(culprit_checks::Pipeline::builtin()), snapshot).unwrap_err();
        assert_eq!(error.detail, Some(culprit_core::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }

    #[test]
    fn retained_reads_use_the_admitted_owner_format() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::POSTGRES]).unwrap();
        let reader = RetainedAccess::resolve(Some(&roster), culprit_core::engine_ids::POSTGRES).unwrap();
        let postgres = r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#;
        let mysql = r#"{"query_block":{"select_id":1,"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":10}}}"#;
        let mut steps = Vec::new();
        let plan = reader.parse_observing(postgres, |step, owner| steps.push((step, owner.id()))).unwrap().unwrap();
        assert_eq!(plan.engine, culprit_core::engine_ids::POSTGRES);
        assert!(!steps.is_empty());
        assert!(steps.iter().all(|(_, id)| *id == culprit_core::engine_ids::POSTGRES));
        assert!(
            reader.parse_observing(mysql, |step, _| panic!("a foreign format reached {step:?}")).unwrap().is_none()
        );
    }
}
