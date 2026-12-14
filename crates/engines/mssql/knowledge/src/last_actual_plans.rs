//! Settings that decide whether Culprit can show what a query actually did: SQL Server's last actual plan per query and
//! live per-operator progress.

use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, Scan, ScoreBasis, Verdict, Wording, Words,
    evidence::Requirement,
};
use culprit_model::{
    Fix, Result, Severity,
    finding::{Category, Confidence, Subject, SubjectKind},
    t,
};

const ID: &str = "last-actual-plans";
const LAST_STATS: &str = "LAST_QUERY_PLAN_STATS";
const LIVE_PROFILING: &str = "LIGHTWEIGHT_QUERY_PROFILING";

const SETTING_SCORE: f64 = 4.8;
pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl =
        CheckDecl::new(culprit_model::CheckId::parse(ID).expect("declared check ID"), Category::Configuration, || {
            culprit_check_kit::CheckText {
                title: culprit_model::t!("check.last_actual_plans.info.title"),
                description: culprit_model::t!("check.last_actual_plans.info.description"),
            }
        });
    decl.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
    decl.requires = &[Requirement::Observed(|scan| {
        let fields = scan.base().fields();
        !fields.settings.is_empty() && fields.workload.as_ref().is_some_and(|w| !w.queries.is_empty())
    })];
    decl
});

#[derive(Clone, Copy)]
pub struct LastActualPlans;

impl Diagnosis for LastActualPlans {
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

culprit_check_kit::diagnose!(LastActualPlans);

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
    Verdict {
        category: Category::Configuration,
        severity: Severity::Low,
        confidence: Confidence::High,
        actionability: Default::default(),
    }
}

fn setting_decision(off: SettingOff) -> Decision<SettingOff> {
    let (key, setting) = match off {
        SettingOff::LastQueryPlanStats { .. } => ("last-query-plan-stats", LAST_STATS),
        SettingOff::LightweightQueryProfiling => ("lightweight-query-profiling", LIVE_PROFILING),
    };
    Decision {
        case: off,
        subject_key: key.into(),
        subject: Subject { kind: SubjectKind::Setting, name: setting.into() },
        evidence: Evidence {
            impact: ImpactEvidence { score: ScoreBasis::Explicit(SETTING_SCORE), ..Default::default() },
            ..Default::default()
        },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
    }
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
                sql: Some(culprit_model::SuggestedSql::from_fragment(
                    culprit_mssql_portable::advice_fragments::ENABLE_LAST_PLAN_STATS,
                )),
                cost: Some(t!("check.last_actual_plans.last_query_plan_stats.fix_cost")),
            });
            let verify_msg = culprit_model::message!(
                "check.last_actual_plans.last_query_plan_stats.verify",
                queries = culprit_model::message!("ui.common.view.queries"),
                last_run = culprit_model::message!("ui.common.last_run")
            );
            f.verify = vec![verify_msg.render()];
            f.messages.verify = vec![verify_msg];
        }
        SettingOff::LightweightQueryProfiling => {
            f.title = t!("check.last_actual_plans.lightweight_query_profiling.title");
            f.summary = t!("check.last_actual_plans.lightweight_query_profiling.summary");
            f.fix = Some(Fix {
                summary: t!("check.last_actual_plans.lightweight_query_profiling.fix"),
                sql: Some(culprit_model::SuggestedSql::from_fragment(
                    culprit_mssql_portable::advice_fragments::ENABLE_LIGHTWEIGHT_PROFILING,
                )),
                cost: Some(t!("check.last_actual_plans.lightweight_query_profiling.fix_cost")),
            });
            let verify_msg = culprit_model::message!(
                "check.last_actual_plans.lightweight_query_profiling.verify",
                live = culprit_model::message!("ui.common.view.live")
            );
            f.verify = vec![verify_msg.render()];
            f.messages.verify = vec![verify_msg];
        }
    }
    f
}
