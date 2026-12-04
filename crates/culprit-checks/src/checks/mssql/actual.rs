//! Settings that decide whether Culprit can show what a query actually did: SQL Server's last actual plan per query and
//! live per-operator progress.

use std::sync::LazyLock;

use crate::evidence::Requirement as Evidence;
use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Scan, ScoreBasis, Verdict, Wording, Words, evidence::Requirement,
};
use culprit_model::Result;

use super::kit;
use culprit_core::{
    Category, CheckInfo, Confidence, EngineAccess, Finding, Fix, Severity, SnapshotDraft as Snapshot, SubjectKind, t,
};

use culprit_core::Check;

use crate::support::base_score;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[&dyn Check] = &[&LastActualPlansCheck];

const ID: &str = "last-actual-plans";
const LAST_STATS: &str = "LAST_QUERY_PLAN_STATS";
const LIVE_PROFILING: &str = "LIGHTWEIGHT_QUERY_PROFILING";

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    kit::declaration(
        ID,
        Category::Configuration,
        &[],
        &[Requirement::Observed(|scan| {
            let fields = scan.base().fields();
            !fields.settings.is_empty() && fields.workload.as_ref().is_some_and(|w| !w.queries.is_empty())
        })],
    )
});

impl Diagnosis for LastActualPlansCheck {
    type Case<'s> = SettingOff;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<SettingOff>>> {
        let fields = scan.base().fields();
        let workload = fields.workload.as_ref().is_some_and(|w| !w.queries.is_empty());
        Ok(off_settings(workload, fields.server.is_managed(), |name| {
            fields
                .settings
                .iter()
                .find(|setting| setting.name.eq_ignore_ascii_case(name))
                .is_some_and(|setting| setting_is_off(&setting.value))
        })
        .into_iter()
        .map(setting_decision)
        .collect())
    }

    fn verdict(&self, _: &SettingOff) -> Verdict {
        setting_verdict()
    }

    fn word(&self, _: &Wording<'_>, case: &SettingOff) -> Words {
        setting_words(*case)
    }
}

culprit_check_kit::diagnose!(LastActualPlansCheck);

pub fn last_actual_plans_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.last_actual_plans.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_core::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.last_actual_plans.info.description"),
    }
}

check!(
    LastActualPlansCheck: last_actual_plans_info,
    decide = settings_off, policy = admitted,
    render = setting_off_finding,
    case<'s> = SettingOff,
    evidence = &[Evidence::Settings, Evidence::Query(crate::evidence::QueryMeasure::Work)],
);

/// A setting that keeps Culprit from showing what a query actually did, off for this database.
#[derive(Clone, Copy)]
pub enum SettingOff {
    /// LAST_QUERY_PLAN_STATS: no last actual plan per cached query. `trace_flag`: the server is one you manage, where
    /// trace flag 2451 turns the same on for the whole server.
    LastQueryPlanStats { trace_flag: bool },
    /// LIGHTWEIGHT_QUERY_PROFILING: no live per-operator progress.
    LightweightQueryProfiling,
}

fn setting_is_off(value: &str) -> bool {
    matches!(value.trim(), "0" | "OFF" | "off" | "false")
}

fn settings_off(snapshot: &Snapshot, access: EngineAccess) -> Vec<SettingOff> {
    if access.id() != culprit_core::engine_ids::MSSQL {
        return Vec::new();
    }
    off_settings(
        snapshot.workload.as_ref().is_some_and(|w| !w.queries.is_empty()),
        snapshot.server.is_managed(),
        |name| snapshot.setting(name).is_some_and(|setting| setting_is_off(&setting.value)),
    )
}

/// Report only an existing setting and only with observed workload.
fn off_settings(workload: bool, managed: bool, off: impl Fn(&str) -> bool) -> Vec<SettingOff> {
    if !workload {
        return Vec::new();
    }
    let mut out = Vec::new();
    if off(LAST_STATS) {
        // Trace flag 2451 keeps them server-wide whatever this setting says; the scan reads no trace flags. Only a
        // server you manage takes it: Azure SQL Database has no trace flags, and the other managed services allow only
        // their own list, so there the sentence would point at something that can't be set.
        out.push(SettingOff::LastQueryPlanStats { trace_flag: !managed });
    }
    if off(LIVE_PROFILING) {
        out.push(SettingOff::LightweightQueryProfiling);
    }
    out
}

fn setting_verdict() -> Verdict {
    kit::verdict(Category::Configuration, Severity::Low, Confidence::High)
}

fn setting_decision(off: SettingOff) -> Decision<SettingOff> {
    let (key, setting) = match off {
        SettingOff::LastQueryPlanStats { .. } => ("last-query-plan-stats", LAST_STATS),
        SettingOff::LightweightQueryProfiling => ("lightweight-query-profiling", LIVE_PROFILING),
    };
    let mut decision = kit::decision(off, key, SubjectKind::Setting, setting);
    decision.evidence.impact.score = ScoreBasis::Explicit(base_score(Severity::Low) * 0.6);
    decision
}

fn setting_off_finding(_: &Snapshot, off: SettingOff) -> Finding {
    kit::legacy(&DECLARATION, setting_decision(off), setting_verdict(), setting_words(off))
}

fn setting_words(off: SettingOff) -> Words {
    let mut f = Words { impact_label: t!("check.last_actual_plans.impact"), ..Default::default() };
    match off {
        SettingOff::LastQueryPlanStats { trace_flag } => {
            f.title = t!("check.last_actual_plans.last_query_plan_stats.title");
            let mut summary = vec![t!("check.last_actual_plans.last_query_plan_stats.summary")];
            if trace_flag {
                summary.push(t!("check.last_actual_plans.last_query_plan_stats.trace_flag"));
            }
            f.summary = summary.join(" ");
            f.fix = Some(Fix {
                summary: t!("check.last_actual_plans.last_query_plan_stats.fix"),
                sql: Some("ALTER DATABASE SCOPED CONFIGURATION SET LAST_QUERY_PLAN_STATS = ON;".into()),
                cost: Some(t!("check.last_actual_plans.last_query_plan_stats.fix_cost")),
            });
            f.verify = vec![t!(
                "check.last_actual_plans.last_query_plan_stats.verify",
                queries = culprit_core::t!("ui.common.view.queries"),
                last_run = culprit_core::t!("ui.common.last_run")
            )];
        }
        SettingOff::LightweightQueryProfiling => {
            f.title = t!("check.last_actual_plans.lightweight_query_profiling.title");
            f.summary = t!("check.last_actual_plans.lightweight_query_profiling.summary");
            f.fix = Some(Fix {
                summary: t!("check.last_actual_plans.lightweight_query_profiling.fix"),
                sql: Some("ALTER DATABASE SCOPED CONFIGURATION SET LIGHTWEIGHT_QUERY_PROFILING = ON;".into()),
                cost: Some(t!("check.last_actual_plans.lightweight_query_profiling.fix_cost")),
            });
            f.verify = vec![t!(
                "check.last_actual_plans.lightweight_query_profiling.verify",
                live = culprit_core::t!("ui.common.view.live")
            )];
        }
    }
    f
}

/// The findings the check makes of `snapshot`.
#[cfg(test)]
fn last_actual_plans(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &culprit_core::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::Check::run_in(
            &LastActualPlansCheck,
            snapshot,
            culprit_core::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(name: &str) -> Snapshot {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../fixtures/{name}"));
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn explains_what_last_query_plan_stats_unlocks() {
        let s = snapshot("mssql-demo.json");
        let found = last_actual_plans(&s);
        assert_eq!(found.len(), 1, "the demo has LAST_QUERY_PLAN_STATS off and lightweight profiling on");
        assert_eq!(found[0].id, "last-actual-plans:last-query-plan-stats");
        assert!(found[0].fix.as_ref().unwrap().sql.as_deref().unwrap().contains("LAST_QUERY_PLAN_STATS = ON"));
        assert!(found[0].summary.contains("Trace flag 2451"), "a server you manage can set it: {}", found[0].summary);
        assert!(found[0].summary.contains("eligible cached"), "{}", found[0].summary);
        assert!(
            found[0].summary.contains("Simple transactional queries may retain only the root operator"),
            "{}",
            found[0].summary
        );
        assert!(found[0].verify[0].contains("when available"), "{:?}", found[0].verify);
        assert!(found[0].verify[0].contains("uncached or evicted"), "{:?}", found[0].verify);
        assert!(last_actual_plans(&snapshot("postgres-demo.json")).is_empty());
    }

    // Azure SQL Database has no trace flags: the finding doesn't point at one.
    #[test]
    fn a_trace_flag_is_mentioned_only_where_one_can_be_set() {
        let mut s = snapshot("mssql-demo.json");
        s.server.platform = Some(culprit_core::Platform::AzureSqlDatabase);
        let found = last_actual_plans(&s);
        assert!(!found[0].summary.contains("Trace flag"), "{}", found[0].summary);
        assert!(found[0].fix.as_ref().unwrap().sql.as_deref().unwrap().contains("LAST_QUERY_PLAN_STATS = ON"));
    }
}
