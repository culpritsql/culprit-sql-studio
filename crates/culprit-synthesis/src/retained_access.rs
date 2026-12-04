//! Bind retained interpretation to the authenticated original and the operation's roster.
use culprit_core::{
    EngineId, Plan, PlanPolicy, ResolvedEngine, Result, Roster, SnapshotDraft as Snapshot, telemetry::DeliveryProblem,
};
use culprit_plans::{PlanReadError, PlanReadStep, PlanSource};

#[derive(Clone, Copy)]
pub(crate) enum RetainedAccess<'a> {
    Admitted { roster: &'a Roster, owner: ResolvedEngine },
}

impl<'a> RetainedAccess<'a> {
    pub(crate) fn resolve(roster: Option<&'a Roster>, id: EngineId) -> Result<Self> {
        let roster = roster.ok_or(culprit_core::EngineRefusal::InvalidSource)?;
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
        self.owner().ok_or_else(|| culprit_core::EngineRefusal::InvalidSource.into())
    }

    pub(crate) fn archive_placeholder_sources(self) -> Result<&'static [&'static str]> {
        Ok(culprit_core::native_spec(self.admitted_owner()?).archive_placeholder_sources())
    }

    pub(crate) fn roster(self) -> Option<&'a Roster> {
        let Self::Admitted { roster, .. } = self;
        Some(roster)
    }

    pub(crate) fn require_parser(self, tag: &str) -> Result<()> {
        let Self::Admitted { roster, owner } = self;
        culprit_core::analysis::plan_presentation::scope(roster)
            .require_codec(&owner.id(), tag)
            .map_err(|refusal| PlanReadError::from(refusal).into_error())
    }

    pub(crate) fn detect(self, text: &str) -> Result<Option<culprit_plans::DetectedFormat>> {
        let Self::Admitted { roster, owner } = self;
        match culprit_plans::detect_in(
            text,
            PlanSource::Retained(&owner.id()),
            false,
            culprit_core::analysis::plan_presentation::scope(roster),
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
            culprit_core::analysis::plan_presentation::scope(roster),
            observe,
        ) {
            Ok(plan) => Ok(Some(plan)),
            Err(PlanReadError::Invalid(_)) => Ok(None),
            Err(refusal) => Err(refusal.into_error()),
        }
    }

    pub(crate) fn run(
        self,
        pipeline: &culprit_core::analysis::Pipeline,
        snapshot: Snapshot,
    ) -> Result<culprit_core::Report> {
        let Self::Admitted { roster, owner } = self;
        pipeline.run_admitted(snapshot, roster, owner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
