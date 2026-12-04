//! Bind retained interpretation to the authenticated original and the operation's roster.
use culprit_core::{EngineId, Plan, PlanPolicy, ResolvedEngine, Result, Roster, Snapshot, telemetry::DeliveryProblem};
use culprit_plans::admission::{BUILTIN_PLAN_FORMATS, PlanReadError, PlanReadStep, PlanRoster};

#[derive(Clone, Copy)]
pub(crate) enum RetainedAccess<'a> {
    Legacy(EngineId),
    Admitted { roster: &'a Roster, owner: ResolvedEngine },
}

impl<'a> RetainedAccess<'a> {
    pub(crate) fn resolve(roster: Option<&'a Roster>, id: EngineId) -> Result<Self> {
        match roster {
            Some(roster) => Ok(Self::Admitted { roster, owner: roster.require(&id)? }),
            None => Ok(Self::Legacy(id)),
        }
    }

    pub(crate) fn bind(roster: &'a Roster, owner: ResolvedEngine, id: EngineId) -> Result<Self> {
        if owner.id() != id {
            return Err(DeliveryProblem::Integrity.error());
        }
        let admitted = roster.require(&id)?;
        Ok(Self::Admitted { roster, owner: admitted })
    }

    pub(crate) fn id(self) -> EngineId {
        match self {
            Self::Admitted { owner, .. } => owner.id(),
            Self::Legacy(id) => id,
        }
    }

    pub(crate) fn owner(self) -> Option<ResolvedEngine> {
        match self {
            Self::Admitted { owner, .. } => Some(owner),
            Self::Legacy(_) => None,
        }
    }

    pub(crate) fn admitted_owner(self) -> Result<ResolvedEngine> {
        match self {
            Self::Admitted { owner, .. } => Ok(owner),
            Self::Legacy(id) => culprit_core::builtin_roster().require(&id),
        }
    }

    pub(crate) fn archive_placeholder_sources(self) -> Result<&'static [&'static str]> {
        Ok(self.admitted_owner()?.spec().archive_placeholder_sources)
    }

    pub(crate) fn roster(self) -> Option<&'a Roster> {
        match self {
            Self::Admitted { roster, .. } => Some(roster),
            Self::Legacy(_) => None,
        }
    }

    pub(crate) fn require_parser(self, format: culprit_plans::PlanFormat) -> Result<()> {
        if let Self::Admitted { roster, owner } = self {
            PlanRoster::new(roster, BUILTIN_PLAN_FORMATS)
                .require_parser(owner.plan_policy(), format)
                .map_err(|refusal| PlanReadError::Refused(refusal).into_error())?;
        }
        Ok(())
    }

    pub(crate) fn parse(self, text: &str) -> Result<Option<Plan>> {
        self.parse_observing(text, |_, _| {})
    }

    fn parse_observing(self, text: &str, observe: impl FnMut(PlanReadStep, PlanPolicy)) -> Result<Option<Plan>> {
        match self {
            Self::Admitted { roster, owner } => {
                match PlanRoster::new(roster, BUILTIN_PLAN_FORMATS).parse_retained(text, owner, observe) {
                    Ok(plan) => Ok(Some(plan)),
                    Err(PlanReadError::Invalid(_)) => Ok(None),
                    Err(refusal) => Err(refusal.into_error()),
                }
            }
            Self::Legacy(id) => {
                let roster = culprit_core::builtin_roster();
                let owner = roster.require(&id)?;
                Ok(PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS).parse_retained(text, owner, observe).ok())
            }
        }
    }

    pub(crate) fn run(self, pipeline: &culprit_checks::Pipeline, snapshot: Snapshot) -> Result<culprit_core::Report> {
        match self {
            Self::Admitted { roster, owner } => pipeline.run_admitted(snapshot, roster, owner),
            Self::Legacy(id) => {
                let roster = culprit_core::builtin_roster();
                pipeline.run_admitted(snapshot, &roster, roster.require(&id)?)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::Engine;

    #[test]
    fn retained_reads_use_the_admitted_owner_format() {
        let roster = Roster::new([Engine::Postgres]).unwrap();
        let reader = RetainedAccess::resolve(Some(&roster), Engine::Postgres).unwrap();
        let postgres = r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#;
        let mysql = r#"{"query_block":{"select_id":1,"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":10}}}"#;
        let mut steps = Vec::new();
        let plan = reader.parse_observing(postgres, |step, owner| steps.push((step, owner.id()))).unwrap().unwrap();
        assert_eq!(plan.engine, Engine::Postgres);
        assert!(!steps.is_empty());
        assert!(steps.iter().all(|(_, id)| *id == Engine::Postgres));
        assert!(
            reader.parse_observing(mysql, |step, _| panic!("a foreign format reached {step:?}")).unwrap().is_none()
        );
    }
}
