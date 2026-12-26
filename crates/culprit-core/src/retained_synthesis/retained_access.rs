//! Bind retained interpretation to the authenticated original and the operation's roster.
use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
use crate::{Report, SnapshotDraft as Snapshot, synthesis_report::RetainedReportParts};
use culprit_check_kit::Contributions;
use culprit_model::{Engine, EngineId, Result, Roster, error_detail::DeliveryProblem};
use culprit_portable_roster::BuiltinPlan as Plan;

/// The roster and owner Core admitted together before calling a retained evidence policy.
#[derive(Clone, Copy)]
pub struct RetainedAccess<'a> {
    roster: &'a Roster,
    owner: Engine,
}

impl<'a> RetainedAccess<'a> {
    pub(crate) fn resolve(roster: &'a Roster, id: EngineId) -> Result<Self> {
        Ok(Self { roster, owner: roster.require(&id)? })
    }

    pub(crate) fn bind(roster: &'a Roster, owner: Engine, id: EngineId) -> Result<Self> {
        if owner.id() != id {
            return Err(DeliveryProblem::Integrity.error());
        }
        Self::resolve(roster, id)
    }

    pub fn id(self) -> EngineId {
        self.owner.id()
    }

    pub fn owner(self) -> Engine {
        self.owner
    }

    pub fn roster(self) -> &'a Roster {
        self.roster
    }

    pub(crate) fn plan_parser(roster: &'a Roster) -> impl Fn(Engine, &str) -> Result<Option<Plan>> + 'a {
        let plans = crate::analysis::plan_presentation::scope(roster);
        move |owner, text| plans.read_retained(text, &owner.id(), |_, _| {})
    }

    pub(crate) fn run_with_contributions(
        self,
        builder: &dyn ReportPartsBuilder,
        snapshot: Snapshot,
        contributions: &Contributions,
    ) -> Result<Report> {
        let Self { roster, owner } = self;
        culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot, roster, owner, contributions },
            |input| builder.build(input),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Contributions, DeliveryProblem, Report, ReportInput, ReportPartsBuilder, Result, RetainedAccess, Roster,
        Snapshot,
    };
    use crate::Finding;

    #[test]
    fn a_retained_report_judges_the_saved_settings_and_refuses_a_section_of_another_scan() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let state = culprit_mssql::query_store::settings::ACTUAL_STATE;
        snapshot.settings.retain(|setting| !setting.name.eq_ignore_ascii_case(state));
        let access = RetainedAccess::resolve(&roster, snapshot.server.engine.clone()).unwrap();
        let pipeline = crate::analysis::Pipeline::builtin();
        let stores_off = |snapshot: &Snapshot| {
            let supplied = Contributions::default();
            let report = access.run_with_contributions(&pipeline, snapshot.clone(), &supplied).unwrap();
            assert_eq!(report.evidence.unwrap().input.id, snapshot.id);
            report.findings.iter().filter(|finding| finding.id == "config:query-store").count()
        };
        assert_eq!(stores_off(&snapshot), 0, "nobody knows the state");
        snapshot.settings.push(culprit_model::catalog::Setting {
            name: state.into(),
            value: "OFF".into(),
            default_value: None,
            scope: "database".into(),
        });
        assert_eq!(stores_off(&snapshot), 1);

        let elsewhere = culprit_model::SectionProvenance {
            engine: snapshot.server.engine.clone(),
            scan_id: Some("different-scan".into()),
            database: snapshot.identity.clone(),
            taken_at: culprit_model::UtcInstant::parse(&snapshot.taken_at).unwrap(),
        };
        let signals = culprit_check_kit::Contributed::new(elsewhere, Vec::new());
        let stale = Contributions { dashboard: Some(signals), ..Default::default() };
        let error = access.run_with_contributions(&pipeline, snapshot, &stale).unwrap_err();
        assert_eq!(
            error.message,
            culprit_model::error::Error::from(culprit_model::EngineRefusal::InvalidSource).message
        );
    }

    #[test]
    fn mysql_configuration_uses_the_same_kit_check_on_live_and_retained_scans() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
        snapshot.settings.retain(|setting| !["performance_schema", "slow_query_log"].contains(&setting.name.as_str()));
        snapshot.settings.extend(["performance_schema", "slow_query_log"].map(|name| {
            culprit_model::catalog::Setting {
                name: name.into(),
                value: "OFF".into(),
                default_value: None,
                scope: "server".into(),
            }
        }));
        let owner = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
        let replay = RetainedAccess::resolve(&roster, owner.id()).unwrap();
        let pipeline = crate::analysis::Pipeline::builtin();
        let config = |report: Report| {
            report.findings.into_iter().filter(|finding| finding.check == "config").collect::<Vec<_>>()
        };

        let live = config(crate::analysis::analyze_admitted(snapshot.clone(), &[], &roster, owner).unwrap());
        let retained =
            config(replay.run_with_contributions(&pipeline, snapshot.clone(), &Contributions::default()).unwrap());
        let without_case = |findings: &[Finding]| {
            let mut findings = findings.to_vec();
            findings.iter_mut().for_each(|finding| finding.facts.case = None);
            serde_json::to_value(findings).unwrap()
        };
        assert_eq!(without_case(&retained), without_case(&live));
        assert!(live.iter().all(|finding| finding.facts.case.is_some()));
        // Whoever replays it has the rows for the case.
        assert!(retained.iter().all(|finding| finding.facts.case.is_none()));
        let disabled = live.iter().find(|finding| finding.id == "config:performance_schema").unwrap();
        assert_eq!(disabled.severity, culprit_model::Severity::High);
        assert_eq!(disabled.facts.cause, Some(culprit_model::finding::FindingCause::StatisticsCapture));
        assert!(
            crate::test_support::granted_fix(&snapshot, disabled.fix.as_ref().unwrap())
                .unwrap()
                .contains("[mysqld]\nperformance_schema = ON")
        );
        assert!(!live.iter().any(|finding| finding.id == "config:slow_query_log"));

        let settings = snapshot
            .sources
            .iter_mut()
            .find(|source| source.source == culprit_model::coverage::sources::SETTINGS)
            .unwrap();
        settings.state = culprit_model::coverage::SourceState::Unavailable;
        snapshot.settings.clear();
        assert!(config(crate::analysis::analyze_admitted(snapshot.clone(), &[], &roster, owner).unwrap()).is_empty());
        assert!(
            config(replay.run_with_contributions(&pipeline, snapshot, &Contributions::default()).unwrap()).is_empty()
        );
    }

    #[test]
    fn a_host_report_builder_cannot_substitute_a_different_observation() {
        struct ReplaceId(culprit_core::analysis::Pipeline);
        impl ReportPartsBuilder for ReplaceId {
            fn recorded_statements(
                &self,
                owner: culprit_model::Engine,
            ) -> Option<&'static dyn culprit_check_kit::recorded_statement::RecordedStatements> {
                self.0.recorded_statements(owner)
            }
            fn required_capabilities(&self, roster: &Roster) -> std::collections::BTreeSet<culprit_model::Capability> {
                self.0.required_capabilities(roster)
            }
            fn responsible(
                &self,
                check: &culprit_model::CheckId,
            ) -> Result<culprit_protocol::derived_diagnosis::responsibility::Responsibility> {
                self.0.responsible(check)
            }
            fn build(&self, input: ReportInput<'_>) -> Result<Report> {
                let mut report = self.0.build(input)?;
                report.snapshot.id = "different-observation".into();
                Ok(report)
            }
        }
        let roster = culprit_portable_roster::builtin_roster();
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
        let access = RetainedAccess::resolve(&roster, snapshot.server.engine.clone()).unwrap();
        let error = access
            .run_with_contributions(
                &ReplaceId(culprit_core::analysis::Pipeline::builtin()),
                snapshot,
                &Contributions::default(),
            )
            .unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }

    #[test]
    fn retained_reads_use_the_admitted_owner_format() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let reader = RetainedAccess::resolve(&roster, culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let postgres = r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#;
        let mysql = r#"{"query_block":{"select_id":1,"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":10}}}"#;
        let scope = crate::analysis::plan_presentation::scope(reader.roster());
        let mut steps = Vec::new();
        let plan =
            scope.read_retained(postgres, &reader.id(), |step, owner| steps.push((step, owner.id()))).unwrap().unwrap();
        assert_eq!(plan.engine, culprit_portable_roster::engine_ids::POSTGRES);
        let cached = scope.read_cache_definition(postgres, &reader.id()).unwrap().unwrap();
        assert_eq!(plan.engine, cached.engine);
        assert!(scope.read_cache_definition(mysql, &reader.id()).unwrap().is_none());
        assert!(!steps.is_empty());
        assert!(steps.iter().all(|(_, id)| *id == culprit_portable_roster::engine_ids::POSTGRES));
        assert!(
            scope
                .read_retained(mysql, &reader.id(), |step, _| panic!("a foreign format reached {step:?}"))
                .unwrap()
                .is_none()
        );
    }
}
