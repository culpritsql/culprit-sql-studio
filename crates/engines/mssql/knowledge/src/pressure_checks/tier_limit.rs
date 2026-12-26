//! Grade tier-limited resources from their selected period and observed accounting population.

use super::utilization::{Dimension, LimitReached, Resource};
use crate::MssqlCheck;
use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Judges, Scan, Verdict, Wording, Words, evidence::requirements::Requirement,
};
use culprit_model::finding::{Category, Confidence, FindingRole, SubjectKind};
use culprit_model::resources::{DataIoAccounting, ResourceSample};
use culprit_model::span::last_span;
use culprit_model::{Fix, Result, Severity, SharedResourceKind, Unit, format, key, t};
use std::sync::LazyLock;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = super::declaration(
        MssqlCheck::TierLimit,
        Category::Configuration,
        crate::who::TIER_LIMIT,
        &[Requirement::TimeAtLimits],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.tier_limit.info.title"),
            description: culprit_model::t!("check.tier_limit.info.description"),
        },
    );
    declaration.refine_role = Some(FindingRole::TierLimit);
    // An elastic pool and a managed instance have limits of their own, which all their databases share.
    declaration.judges = Judges::WholeServerToo;
    declaration
});

pub struct TierLimitDiagnosis;

impl Diagnosis for TierLimitDiagnosis {
    type Case<'s> = TierLimit;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<TierLimit>>> {
        let fields = scan.base().fields();
        let added_up = fields.pressure.as_ref().and_then(|pressure| pressure.limits.as_ref());
        let reached = match added_up {
            Some(limits) => {
                let of = |resource: Resource| limits.iter().find(|time| time.limit == resource.limit());
                Resource::ALL.into_iter().filter_map(|resource| Some((resource, of(resource)?.into()))).collect()
            }
            None => sampled(&fields.resources),
        };
        let in_a_pool = scan.whole_server().is_some_and(|server| server.kind == SharedResourceKind::Pool);
        Ok(reached
            .into_iter()
            .filter_map(|(resource, reached)| TierLimit::of(resource, reached, in_a_pool))
            .map(|case| decision(case, &scan.server().database))
            .collect())
    }

    fn verdict(&self, case: &TierLimit) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &TierLimit) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(TierLimitDiagnosis);

/// A resource persistently near its cap over the selected period's samples.
pub struct TierLimit {
    resource: Resource,
    reached: LimitReached,
    /// The cap belongs to an elastic pool, not to one database.
    in_a_pool: bool,
    /// High when it is at its cap in 30% of the samples or more.
    severity: Severity,
}

impl TierLimit {
    fn of(resource: Resource, reached: LimitReached, in_a_pool: bool) -> Option<Self> {
        Some(Self { resource, reached, in_a_pool, severity: reached.alert()? })
    }
}

fn sampled(samples: &[ResourceSample]) -> Vec<(Resource, LimitReached)> {
    if samples.len() < 8 {
        return Vec::new();
    }
    let accounting = ResourceSample::common_data_io_accounting(samples);
    // Keep diagnostic ordering independent of the dashboard gauge order.
    [Dimension::LogWrite, Dimension::Cpu, Dimension::DataIo, Dimension::Workers]
        .into_iter()
        .filter_map(|dimension| Some((dimension.resource(accounting)?, dimension.measure(samples)?.reached)))
        .collect()
}

fn verdict(case: &TierLimit) -> Verdict {
    super::verdict(Category::Configuration, case.severity, Confidence::High)
}

fn metrics(l: &TierLimit) -> Vec<culprit_check_kit::MetricEvidence> {
    vec![
        super::metric(key!("check.tier_limit.metric.at_limit"), l.reached.at_limit, Unit::Ratio),
        super::metric(key!("check.tier_limit.metric.peak"), l.reached.peak / 100.0, Unit::Ratio),
    ]
}

fn decision(case: TierLimit, database: &str) -> Decision<TierLimit> {
    let key = case.resource.key();
    let mut decided = super::decision(case, key, SubjectKind::Database, database);
    decided.facts.advice.batch_writes_before_capacity_change =
        matches!(decided.case.resource, Resource::LogWrite).then_some(true);
    decided.evidence.metrics = metrics(&decided.case);
    decided.evidence.impact.score = culprit_check_kit::ScoreBasis::Explicit(
        culprit_check_kit::severity_score(decided.case.severity) + decided.case.reached.at_limit * 30.0,
    );
    decided
}

fn words(l: &TierLimit) -> Words {
    let mut f = Words { metric_labels: super::metric_labels(&metrics(l)), ..Default::default() };
    let span = last_span(l.reached.hours);
    let share = format::percent(l.reached.at_limit);
    let (name, caps, effect, fix, verify) = match l.resource {
        Resource::LogWrite => (
            t!("check.tier_limit.log_write.name"),
            t!("check.tier_limit.log_write.caps"),
            t!("check.tier_limit.log_write.effect"),
            t!("check.tier_limit.log_write.fix"),
            t!(
                "check.tier_limit.log_write.verify",
                health = t!("core.dashboard.tile.health"),
                dashboard = t!("ui.common.view.dashboard")
            ),
        ),
        Resource::Cpu => (
            t!("check.tier_limit.cpu.name"),
            t!("check.tier_limit.cpu.caps"),
            t!("check.tier_limit.cpu.effect"),
            t!(
                "check.tier_limit.cpu.fix",
                waits = t!("core.dashboard.tile.waits"),
                cpu = t!("core.waits.category.cpu.label")
            ),
            t!(
                "check.tier_limit.cpu.verify",
                health = t!("core.dashboard.tile.health"),
                dashboard = t!("ui.common.view.dashboard")
            ),
        ),
        Resource::DataFileIo => data_io_words(DataIoAccounting::DataFiles, t!("check.tier_limit.data_io.fix")),
        Resource::ComputeLocalSsdIo => {
            data_io_words(DataIoAccounting::ComputeLocalSsd, t!("check.tier_limit.local_ssd.fix"))
        }
        Resource::Workers => (
            t!("check.tier_limit.workers.name"),
            t!("check.tier_limit.workers.caps"),
            t!("check.tier_limit.workers.effect", error = refusal(l)),
            t!("check.tier_limit.workers.fix"),
            t!(
                "check.tier_limit.workers.verify",
                health = t!("core.dashboard.tile.health"),
                dashboard = t!("ui.common.view.dashboard")
            ),
        ),
    };
    f.title = t!("check.tier_limit.title", resource = name, share = &share, span = &span);
    f.summary = [
        caps,
        t!(
            "check.tier_limit.summary.samples",
            span = &span,
            share = &share,
            peak = format::digits(format!("{:.0}", l.reached.peak))
        ),
        effect,
        // Throttled resources make requests wait; the worker limit refuses them.
        match l.resource {
            Resource::Workers if l.in_a_pool => t!("check.tier_limit.summary.refused_in_pool"),
            Resource::Workers => t!("check.tier_limit.summary.refused"),
            _ => t!("check.tier_limit.summary.waits"),
        },
        t!("check.tier_limit.summary.not_proof"),
    ]
    .join(" ");
    f.impact_label = t!("check.tier_limit.impact", share = &share);
    f.fix = Some(Fix { summary: fix, sql: None, cost: None });
    f.verify = vec![verify];
    f
}

/// The error that a new request gets when there is no free worker.
fn refusal(limit: &TierLimit) -> &'static str {
    if limit.in_a_pool { "10936" } else { "10928" }
}

fn data_io_words(accounting: DataIoAccounting, fix: String) -> (String, String, String, String, String) {
    (
        accounting.label(),
        accounting.meaning(),
        t!("check.tier_limit.io.effect"),
        fix,
        t!(
            "check.tier_limit.io.verify",
            health = t!("core.dashboard.tile.health"),
            dashboard = t!("ui.common.view.dashboard")
        ),
    )
}
