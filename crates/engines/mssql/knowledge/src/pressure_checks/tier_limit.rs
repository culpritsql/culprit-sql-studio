//! Grade tier-limited resources from their selected period and observed accounting population.

use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use culprit_model::finding::{Category, Confidence, FindingRole, SubjectKind};
use culprit_model::resources::{DataIoAccounting, ResourceSample};
use culprit_model::span::last_span;
use culprit_model::{CheckId, Fix, Result, Severity, Unit, format, key, t};

pub struct TierLimitDiagnosis(CheckDecl);

impl TierLimitDiagnosis {
    pub fn new(id: CheckId) -> Self {
        let mut declaration = super::declaration(id, Category::Configuration);
        declaration.refine_role = Some(FindingRole::TierLimit);
        declaration.requires = &[Requirement::Observed(|scan| scan.base().fields().resources.len() >= 8)];
        Self(declaration)
    }
}

impl Diagnosis for TierLimitDiagnosis {
    type Case<'s> = TierLimit;

    fn declaration(&self) -> &CheckDecl {
        &self.0
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<TierLimit>>> {
        Ok(tier_limits(&scan.base().fields().resources)
            .into_iter()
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

/// A resource Azure caps per tier.
#[derive(Clone, Copy)]
enum Resource {
    LogWrite,
    Cpu,
    DataFileIo,
    ComputeLocalSsdIo,
    Workers,
}

impl Resource {
    /// In the order their findings are listed.
    const ALL: [Resource; 5] =
        [Resource::LogWrite, Resource::Cpu, Resource::DataFileIo, Resource::ComputeLocalSsdIo, Resource::Workers];

    /// Its finding's key.
    fn key(self) -> &'static str {
        match self {
            Resource::LogWrite => "log-write",
            Resource::Cpu => "cpu",
            Resource::DataFileIo | Resource::ComputeLocalSsdIo => "data-io",
            Resource::Workers => "workers",
        }
    }

    fn matches_accounting(self, accounting: Option<DataIoAccounting>) -> bool {
        match self {
            Self::DataFileIo => accounting == Some(DataIoAccounting::DataFiles),
            Self::ComputeLocalSsdIo => accounting == Some(DataIoAccounting::ComputeLocalSsd),
            Self::LogWrite | Self::Cpu | Self::Workers => true,
        }
    }

    fn pick(self) -> fn(&ResourceSample) -> Option<f64> {
        match self {
            Resource::LogWrite => |s| s.log_write_pct,
            Resource::Cpu => |s| s.cpu_pct,
            Resource::DataFileIo | Resource::ComputeLocalSsdIo => |s| s.data_io_pct,
            Resource::Workers => |s| s.workers_pct,
        }
    }
}

/// A resource persistently near its cap over the selected period's samples.
pub struct TierLimit {
    resource: Resource,
    /// The share of samples at 95% of the cap or more.
    at_limit: f64,
    /// The highest sample, in percent of the cap.
    peak: f64,
    /// Hours the samples cover.
    hours: f64,
    /// High when it is at its cap in 30% of the samples or more.
    severity: Severity,
}

fn tier_limits(samples: &[ResourceSample]) -> Vec<TierLimit> {
    if samples.len() < 8 {
        return Vec::new();
    }
    let accounting = ResourceSample::common_data_io_accounting(samples);
    Resource::ALL
        .into_iter()
        .filter(|resource| resource.matches_accounting(accounting))
        .filter_map(|resource| {
            let pick = resource.pick();
            let usage =
                super::utilization::resource_usage(samples.iter().map(|sample| (sample.at.as_str(), pick(sample))))?;
            if !usage.measured || usage.at_limit < 0.10 {
                return None;
            }
            Some(TierLimit {
                resource,
                at_limit: usage.at_limit,
                peak: usage.peak,
                hours: usage.hours,
                severity: if usage.at_limit >= 0.3 { Severity::High } else { Severity::Medium },
            })
        })
        .collect()
}

fn verdict(case: &TierLimit) -> Verdict {
    super::verdict(Category::Configuration, case.severity, Confidence::High)
}

fn metrics(l: &TierLimit) -> Vec<culprit_check_kit::MetricEvidence> {
    vec![
        super::metric(key!("check.tier_limit.metric.at_limit"), l.at_limit, Unit::Ratio),
        super::metric(key!("check.tier_limit.metric.peak"), l.peak / 100.0, Unit::Ratio),
    ]
}

fn decision(case: TierLimit, database: &str) -> Decision<TierLimit> {
    let key = case.resource.key();
    let mut decided = super::decision(case, key, SubjectKind::Database, database);
    decided.facts.advice.batch_writes_before_capacity_change =
        matches!(decided.case.resource, Resource::LogWrite).then_some(true);
    decided.evidence.metrics = metrics(&decided.case);
    decided.evidence.impact.score = culprit_check_kit::ScoreBasis::Explicit(
        culprit_check_kit::severity_score(decided.case.severity) + decided.case.at_limit * 30.0,
    );
    decided
}

fn words(l: &TierLimit) -> Words {
    let mut f = Words { metric_labels: super::metric_labels(&metrics(l)), ..Default::default() };
    let span = last_span(l.hours);
    let share = format::percent(l.at_limit);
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
            t!("check.tier_limit.workers.effect"),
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
        t!("check.tier_limit.summary.samples", span = &span, share = &share, peak = format!("{:.0}", l.peak)),
        effect,
        // Throttled resources make requests wait; the worker limit refuses them.
        match l.resource {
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
