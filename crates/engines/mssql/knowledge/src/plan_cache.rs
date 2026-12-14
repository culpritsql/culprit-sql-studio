//! Decide when single-use plans account for a material share of the SQL Server cache.

pub mod definitions;
pub mod grants;
pub mod grants_report;
pub mod memory;
pub mod reads;
pub mod retained;
pub mod runtime;
pub mod summary;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue, Scan,
    ScoreBasis, Verdict, Wording, Words, severity_score,
};
use culprit_model::finding::{
    Actionability, Category, Confidence, ElapsedTimeExplanation, FindingCause, Subject, SubjectKind, VerificationBasis,
    WorkloadDependency,
};
use culprit_model::{
    CheckId, EngineRefusal, FindingFacts, Fix, MetricKey, Result, Severity, SnapshotBase, Unit, format, t,
};

const AD_HOC_SETTING: &str = "optimize for ad hoc workloads";
const DATABASE_AD_HOC_SETTING: &str = "OPTIMIZE_FOR_AD_HOC_WORKLOADS";
const MATERIAL_SINGLE_USE_BYTES: f64 = 256.0 * 1024.0 * 1024.0;
const MATERIAL_CACHE_SHARE: f64 = 0.25;

#[derive(Clone, Copy)]
pub struct PlanCacheEvidence {
    pub total_bytes: f64,
    pub single_use_bytes: f64,
    pub single_use_plans: f64,
}

pub struct PlanCacheCheck<'a> {
    base: &'a SnapshotBase,
    cache: PlanCacheEvidence,
    declaration: CheckDecl,
}

impl<'a> PlanCacheCheck<'a> {
    pub fn bind(base: &'a SnapshotBase, cache: PlanCacheEvidence, id: CheckId) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Queries);
        declaration.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
        declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
        Self { base, cache, declaration }
    }
}

impl Diagnosis for PlanCacheCheck<'_> {
    type Case<'s> = SingleUsePlans;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        if !std::ptr::eq(scan.base(), self.base) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let cache = self.cache;
        if cache.total_bytes <= 0.0 {
            return Ok(Vec::new());
        }
        let share = cache.single_use_bytes / cache.total_bytes;
        if !(cache.single_use_bytes >= MATERIAL_SINGLE_USE_BYTES && share >= MATERIAL_CACHE_SHARE) {
            return Ok(Vec::new());
        }
        let plans = SingleUsePlans {
            plans: cache.single_use_plans,
            bytes: cache.single_use_bytes,
            share,
            action: SingleUseAction::select(scan),
        };
        Ok(vec![decision(plans)?])
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        judge(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        single_use_words(wording, case)
    }
}

culprit_check_kit::diagnose!(PlanCacheCheck<'_>);

fn judge(plans: &SingleUsePlans) -> Verdict {
    Verdict {
        severity: if plans.share >= 0.5 { Severity::Medium } else { Severity::Low },
        actionability: Actionability::OptionalImprovement,
        confidence: Confidence::High,
        category: Category::Configuration,
    }
}

fn number(key: &'static str, value: f64, unit: Unit) -> Result<MetricEvidence> {
    Ok(MetricEvidence { key: Some(MetricKey::parse(key)?), value: MetricValue::Number { value, unit } })
}

fn decision(case: SingleUsePlans) -> Result<Decision<SingleUsePlans>> {
    Ok(Decision {
        subject_key: "plan-cache".into(),
        subject: Subject { kind: SubjectKind::Setting, name: "plan cache".into() },
        evidence: Evidence {
            impact: ImpactEvidence {
                score: ScoreBasis::Explicit(severity_score(judge(&case).severity) + case.share * 10.0),
                ..Default::default()
            },
            metrics: vec![
                number("check.query_family.plan_cache.metric.single_use_plans", case.plans, Unit::Count)?,
                number("check.query_family.plan_cache.metric.their_memory", case.bytes, Unit::Bytes)?,
                number("check.query_family.plan_cache.metric.share", case.share, Unit::Ratio)?,
            ],
            verification_basis: VerificationBasis::Rescan,
            ..Default::default()
        },
        facts: FindingFacts {
            cause: Some(FindingCause::PlanCache),
            workload_dependency: Some(WorkloadDependency::Independent),
            ..Default::default()
        },
        rate_basis: Default::default(),
        tense: culprit_check_kit::Tense::Current,
        case,
    })
}

pub struct SingleUsePlans {
    plans: f64,
    bytes: f64,
    share: f64,
    action: SingleUseAction,
}

enum SingleUseAction {
    Parameterize,
    EnableDatabaseStubs,
    EnableServerStubs,
}

impl SingleUseAction {
    fn select(scan: &Scan<'_>) -> Self {
        use crate::catalog::settings::SettingsCatalog;
        let (catalog, name, action) = if scan.server().on(culprit_model::Platform::AzureSqlDatabase) {
            (SettingsCatalog::Scoped, DATABASE_AD_HOC_SETTING, Self::EnableDatabaseStubs)
        } else {
            (SettingsCatalog::Server, AD_HOC_SETTING, Self::EnableServerStubs)
        };
        match catalog.switch(&scan.base().fields().settings, name) {
            Some(false) => action,
            Some(true) | None => Self::Parameterize,
        }
    }
}

fn single_use_words(wording: &Wording<'_>, plans: &SingleUsePlans) -> Words {
    let bytes = format::bytes(plans.bytes);
    let title = t!("check.query_family.plan_cache.title", share = format::percent(plans.share), size = &bytes);
    let mut summary = vec![t!("check.query_family.plan_cache.summary", plans = format::count(plans.plans))];
    if !matches!(plans.action, SingleUseAction::Parameterize) {
        summary.push(t!("check.query_family.plan_cache.summary_ad_hoc_off"));
    }
    let fix = match plans.action {
        SingleUseAction::Parameterize => {
            Fix { summary: t!("check.query_family.plan_cache.fix.parameterize"), sql: None, cost: None }
        }
        SingleUseAction::EnableDatabaseStubs => Fix {
            summary: t!("check.query_family.plan_cache.fix.stub"),
            sql: Some(culprit_model::SuggestedSql::from_fragment(
                culprit_mssql_portable::advice_fragments::OPTIMIZE_AD_HOC,
            )),
            cost: None,
        },
        SingleUseAction::EnableServerStubs => {
            let change = crate::config_check::advanced_option(
                wording.setting_change(AD_HOC_SETTING, &culprit_model::SettingValue::number(1)),
            );
            let mut summary = vec![t!("check.query_family.plan_cache.fix.stub")];
            if change.sql.is_none() {
                summary.push(change.how);
            }
            Fix { summary: summary.join(" "), sql: change.sql.map(culprit_model::SuggestedSql::advice), cost: None }
        }
    };

    Words {
        title,
        summary: summary.join(" "),
        impact_label: t!("check.query_family.plan_cache.impact", size = &bytes),
        metric_labels: vec![
            t!("check.query_family.plan_cache.metric.single_use_plans"),
            t!("check.query_family.plan_cache.metric.their_memory"),
            t!("check.query_family.plan_cache.metric.share"),
        ],
        fix: Some(fix),
        verify: vec![t!("check.query_family.plan_cache.verify")],
        ..Default::default()
    }
}

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Database plan-cache footprint. The single-use subset contains only Adhoc entries with usecounts=1.
/// This is a cache lookup count, not an execution count; parameterized Prepared entries are excluded.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PlanCacheUse {
    pub single_use_plans: f64,
    pub single_use_bytes: f64,
    pub total_plans: f64,
    pub total_bytes: f64,
}
